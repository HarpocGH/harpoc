import { createHmac, timingSafeEqual, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  realpathSync,
  unlinkSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";
import { domainToASCII } from "node:url";
import type {
  AccessPolicy,
  Agent,
  AgentPolicy,
  AuditChainAnchor,
  AuditVisibilityScope,
  CallerContext,
  CertificateStatus,
  ConnectionConfig,
  CreateSecretResponse,
  ExpiringCertificateInfo,
  ExpiringOAuthTokenInfo,
  ImportCertificateOptions,
  InjectionPolicy,
  InjectionPolicyInput,
  IssuedToken,
  IssuedTokenStatusFilter,
  KeptResponseHeader,
  KeptResponseHeaders,
  KeyClass,
  McpServerConfig,
  McpServerConfigInput,
  OAuthProviderConfig,
  OAuthTokenStatus,
  Permission,
  ProxyUseCheck,
  PublicKeyDescriptor,
  RegisterAgentInput,
  RenderApproval,
  RenderEntry,
  RenderPolicy,
  RenderTemplate,
  ScopeRefusalReason,
  Secret,
  ServerStopTrigger,
  ServerTransport,
  SessionFile,
  SetAgentPermissionsResult,
  SetInjectionPolicyOptions,
  SftpRenderResult,
  SmtpAction,
  SshAction,
  SshAgentUnboundReason,
  SshBootstrapAction,
  SshBootstrapPolicy,
  SshBootstrapRefusalReason,
  SshBootstrapResult,
  TokenPrincipalType,
  UpdateAgentInput,
  UseSecretAction,
  UseSecretResponse,
  VaultApiToken,
  VaultText,
} from "@harpoc/shared";
import {
  AAD_CERT_ACME_ACCOUNT,
  AAD_CERT_PRIVATE_KEY,
  AAD_CONNECTION_CONFIG,
  AAD_INJECTION_POLICY,
  AAD_MCP_SERVER_CONFIG,
  applyTokenEndpointAuth,
  AUDIT_CHAIN_ANCHOR_FORMAT,
  AAD_OAUTH_ACCESS_TOKEN,
  AAD_OAUTH_CLIENT_ID,
  AAD_OAUTH_CLIENT_SECRET,
  AAD_OAUTH_REFRESH_TOKEN,
  AAD_SESSION_AUDIT,
  AAD_SESSION_JWT,
  AAD_SESSION_KEK,
  AES_KEY_LENGTH,
  AgentStatus,
  AuditEventType,
  certificateSubjectOf,
  connectionConfigSchema,
  DEFAULT_SESSION_TTL_MS,
  DEFAULT_SSH_TIMEOUT_MS,
  distinctRenderSlots,
  echoField,
  echoHandle,
  ErrorCode,
  formatHandle,
  injectionPolicyInputSchema,
  injectionPolicySchema,
  isAdminUserCaller,
  isDateMillis,
  isNormalRemotePath,
  isPlainUpstreamHost,
  isProxyTrustedBy,
  isSingleSlotTemplate,
  isValidName,
  isValidSecretNamePattern,
  isVaultVersionSupported,
  isWellFormedVaultVersion,
  IssuedTokenStatus,
  execWrapperName,
  keepsResponseHeader,
  keptEntryNamesOnlyNeverKept,
  keyAlgorithmLabel,
  keyClassOf,
  knownInterpreterName,
  LOCKOUT_DURATIONS_MS,
  LOCKOUT_MAX_ATTEMPTS,
  matchesSecretNameScope,
  MAX_DOCKER_TIMEOUT_MS,
  MAX_KEPT_RESPONSE_HEADER_BYTES,
  MAX_KEPT_RESPONSE_HEADER_VALUE_BYTES,
  MAX_KEPT_RESPONSE_HEADERS,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  MAX_RENDER_VALUE_BYTES,
  MAX_SESSION_TTL_MS,
  MAX_TOKEN_TTL_MS,
  MAX_UNCONSTRAINED_CA_DAYS,
  mcpServerConfigSchema,
  meetsVaultVersionFloor,
  MIN_PASSWORD_LENGTH,
  MIN_REDACTABLE_FRAGMENT,
  OAuthGrantType,
  OAuthProviderPreset,
  oauthScopesSeparator,
  parseHandle,
  parseRenderTemplate,
  PrincipalType,
  proxyPathPrefixSchema,
  RATE_LIMIT_GLOBAL,
  RATE_LIMIT_PER_SECRET,
  RateLimiter,
  RENDER_MIXED_VALUE_REGEX,
  RENDER_SLOT_LIMIT_PER_MINUTE,
  renderSchemaIssues,
  renewalWindowMs,
  ResponseMode,
  SecretStatus,
  SecretType,
  SESSION_CLEANUP_INTERVAL_MS,
  TokenPrincipalType as TokenPrincipalTypeValues,
  SESSION_SLIDE_INTERVAL_MS,
  SSH_BOOTSTRAP_TIMEOUT_MS,
  SSH_HOST_KEY_TYPES,
  SSH_INSTALL_KEY_TYPES,
  TLS_GROUP_NAME_PATTERN,
  TOKEN_LABEL_MAX_LENGTH,
  token,
  tokenScopeRefusal,
  VaultError,
  VaultState,
  VAULT_VERSION,
  VAULT_VERSION_FLOOR,
  vaultText,
} from "@harpoc/shared";
import { AgentRegistry } from "./access/agent-registry.js";
import { PolicyEngine } from "./access/policy-engine.js";
import type { GrantPolicyInput, PolicyPrincipal } from "./access/policy-engine.js";
import type { AuditAttribution, UseMark } from "./audit/attribution.js";
import {
  attributionFromCaller,
  attributionUnderPolicy,
  callerColumns,
  callerInterfaceDetail,
  errorCodeOf,
  withAttribution,
  withoutUse,
} from "./audit/attribution.js";
import { AuditLogger } from "./audit/audit-logger.js";
import { AuditQuery } from "./audit/audit-query.js";
import type {
  AuditChainVerification,
  AuditCounts,
  AuditQueryOptions,
  DecryptedAuditEvent,
} from "./audit/audit-query.js";
import { isRecordedRefusal } from "./audit/unwritten-row.js";
import { assertExpiresAt, notDateMillis } from "./caller-time.js";
import { decrypt, encrypt } from "./crypto/aes-gcm.js";
import type { UnlockedKeys, WrappedKey } from "./crypto/key-hierarchy.js";
import {
  changePassword,
  createVaultKeys,
  decryptName,
  unlockVault,
  unlockVaultWithKey,
  wrapKekWithUnlockKey,
} from "./crypto/key-hierarchy.js";
import { decryptText, encryptText, textOf } from "./crypto/plaintext.js";
import { assertCertificatePemFits } from "./crypto/pem-text.js";
import { privateKeyFromPem } from "./crypto/private-key.js";
import { describeKeyOfUnnamedCurve, describePublicKey } from "./crypto/public-key.js";
import { assertNever } from "./assert-never.js";
import { generateRandomBytes, generateUUIDv7, wipeBuffer } from "./crypto/random.js";
import { assertRequestOfKey, requestPublicKey } from "./crypto/request-key.js";
import {
  actionShapeRefusal,
  imapOperationRefusal,
  snapshotAction,
} from "./injection/action-shape.js";
import { actionTimeoutRefusal } from "./injection/action-timeout.js";
import {
  allowlistNamesAuthority,
  asciiLowerCase,
  controlledPathDirs,
  matchesHostAllowlist,
  matchesPlainUpstream,
  matchesUrlAllowlist,
  resolveAndMatchCommand,
  resolveExecutable,
} from "./injection/allowlist.js";
import { DatabaseInjector } from "./injection/database-injector.js";
import type { DockerExecution } from "./injection/docker/docker-injector.js";
import {
  buildDockerAuditDetails,
  executeDockerRegistryAction,
} from "./injection/docker/docker-injector.js";
import { leaveError, leaveFixed } from "./injection/error-pass.js";
import { unreachedEndpoint } from "./injection/error-words.js";
import { GitInjector } from "./injection/git-injector.js";
import { HttpInjector } from "./injection/http-injector.js";
import type { ImapExecution, ImapOAuth } from "./injection/imap-injector.js";
import { buildImapAuditDetails, ImapInjector } from "./injection/imap-injector.js";
import type { DaemonPaths } from "./injection/local-path.js";
import { McpInjector } from "./injection/mcp-injector.js";
import { McpConnectionRegistry, OlderStateSignal } from "./injection/mcp-registry.js";
import { outside } from "./injection/output-sanitizer.js";
import type { PinnedAnswer } from "./injection/pinned-post.js";
import { answerObject, answerSeconds, pinnedPost } from "./injection/pinned-post.js";
import type { PqStoredConfig } from "./injection/pq-context.js";
import { PQ_JUDGED_CONFIG, assertPqKeyExchange } from "./injection/pq-context.js";
import { TlsWitness, pqTlsOptions } from "./injection/pq-tls.js";
import type { TlsFacts } from "./injection/pq-tls.js";
import { ProcessInjector } from "./injection/process-injector.js";
import type { RenderEntryDetail } from "./injection/render-entry-digest.js";
import { renderEntryDetail, renderEntryDigest } from "./injection/render-entry-digest.js";
import { isResponseModeAllowed } from "./injection/response-mode.js";
import type { SftpExecution } from "./injection/sftp-injector.js";
import { buildSftpAuditDetails, executeSftpAction } from "./injection/sftp-injector.js";
import type { RenderControl, RenderRun, RenderSpawnFields } from "./injection/sftp-render.js";
import { resolveRenderClient, runRender } from "./injection/sftp-render.js";
import type { RenderFailureReason, RenderWritten } from "./injection/sftp/sftp-writer.js";
import type {
  SmtpExecution,
  SmtpOAuth,
  SmtpResolvedAttachment,
} from "./injection/smtp-injector.js";
import { buildSmtpAuditDetails, SmtpInjector, smtpSecurityOf } from "./injection/smtp-injector.js";
import { loadPrivateKey } from "./injection/ssh-agent/key-loader.js";
import type {
  AgentBinding,
  AgentIdentity,
  AgentSignRequest,
} from "./injection/ssh-agent/agent-connection.js";
import { hostsForHostKey } from "./injection/ssh-agent/known-hosts.js";
import { SshReader } from "./injection/ssh-agent/ssh-wire.js";
import { parseUserauthRequest } from "./injection/ssh-agent/userauth-request.js";
import type { SshPqKex } from "./injection/ssh-common.js";
import type { SshPublicKey } from "./injection/ssh-common-keys.js";
import {
  hybridKeysAlone,
  parseSshPublicKey,
  parseSshPublicKeys,
  sameSshKey,
  sshKeyFingerprint,
} from "./injection/ssh-common-keys.js";
import type { HybridListing } from "./injection/ssh-common-version.js";
import {
  readHybridListing,
  refuseClientWithoutKeyType,
  refuseClientWithoutPqKex,
  refuseUnsupportedSshClient,
} from "./injection/ssh-common-version.js";
import type { BootstrapOutcome, SpawnAuditFields } from "./injection/ssh-injector-bootstrap.js";
import { refuseWindowsVaultHost, runBootstrap } from "./injection/ssh-injector-bootstrap.js";
import { SshInjector } from "./injection/ssh-injector.js";
import { validateUrl } from "./injection/url-validator.js";
import type { WebsocketExecution } from "./injection/websocket-injector.js";
import { buildWsAuditDetails, executeWebsocketAction } from "./injection/websocket-injector.js";
import { setJobWrapperUnavailableHandler } from "./injection/win32-job-wrapper.js";
import type { SecretInfo, SecretListEntry } from "./secrets/secret-manager.js";
import { SecretManager } from "./secrets/secret-manager.js";
import { isVaultManagedCertificate } from "./secrets/vault-managed-certificate.js";
import {
  aclFailureReason,
  holdsOnlyVaultAccounts,
  listWindowsAclSync,
  restrictWindowsAclToVaultAccounts,
} from "./session/owner-only.js";
import {
  assertHeldDir,
  assertOwnerOnlyDir,
  assertUnlinkedDir,
  heldVerdict,
} from "./session/path-trust.js";
import { SessionManager, eraseFailureCode, readFailureCode } from "./session/session-manager.js";
import type { SessionExpectation } from "./session/session-manager.js";
import type { SessionKeyProtector } from "./session/session-key-protector.js";
import {
  backupFileName,
  backupSideNames,
  parseBackupFileName,
  pruneBackups,
  removeBackupTemps,
} from "./storage/backup-names.js";
import {
  SqliteStore,
  assertAuditLimitAndSecretId,
  assertAuditTimes,
  isTimeFilter,
  windowsDropsNameEnd,
} from "./storage/sqlite-store.js";
import type {
  AgentRow,
  CertificateRow,
  InjectionPolicyRow,
  McpServerRow,
  OAuthTokenRow,
} from "./storage/sqlite-store.js";
import { takeVaultCopy } from "./storage/vault-copy.js";

export interface VaultEngineOptions {
  dbPath: string;
  sessionPath: string;
  /**
   * Override the session-key protector (default: `createSessionKeyProtector()` — DPAPI on
   * Windows, the Keychain on macOS, Secret Service or the kernel keyring on Linux where its helper
   * is found, none elsewhere and under `HARPOC_SESSION_KEYSTORE=off`).
   */
  sessionKeyProtector?: SessionKeyProtector;
  /**
   * Surface a failed owner-only permission repair on the session file — the
   * POSIX chmod or the Windows icacls step — and the session manager's other
   * warnings, an expired session file whose erase failed, and a session file
   * written with `key_protection: "none"` because the factory found no key
   * store (default: silent — core never logs). A keystore failure is not
   * reported here: it fails the unlock with `SESSION_KEYSTORE_UNAVAILABLE`.
   */
  onSessionFilePermissionRepairFailure?: (error: Error) => void;
  /**
   * Surface the first win32 verdict that the job wrapper is unavailable — no
   * csc, a failed compile or probe run (default: silent — core never logs).
   * Fires at most once per process; meanwhile every win32 spawn runs on the
   * taskkill + sweep tier and a `strict_tree_exit` secret refuses
   * (`STRICT_TREE_EXIT_UNAVAILABLE`). Installed process-wide at construction;
   * the last engine constructed wins.
   */
  onJobWrapperUnavailable?: (reason: string) => void;
  /** Sliding session TTL in ms (default DEFAULT_SESSION_TTL_MS, capped at MAX_SESSION_TTL_MS). Operator knob / test seam. */
  sessionTtlMs?: number;
  /**
   * `"memory"` (deployment model B, M2): no session file is written, slid or watched, and `lock()`
   * erases none — the keys stay in this process until `lock()` or `destroy()`; the monitor's tick,
   * which runs from the first install that succeeds until `destroy()`, only erases an expired
   * session file at the session path. Default `"file"`, the session file as before.
   */
  sessionMode?: "file" | "memory";
}

/** Chain verification plus the current tail (for printing/comparison and re-anchoring). */
export interface AuditChainVerificationReport extends AuditChainVerification {
  tail: AuditChainAnchor | null;
}

/**
 * What one brokered request of the egress proxy targets (`resolveForProxy`):
 * its method, the upstream origin of its TLS reading in the URL's own
 * serialization (`https://host[:port]`), beside it the origin of its plain
 * reading where the proxy has one (`http://127.0.0.1:9000`), which the engine
 * judges, and the path without the query — the query is a credential
 * placement, so it is neither matched nor recorded. `pathPrefix`, where the
 * placeholder stands in a path segment, is what that segment holds before it
 * (`proxyPathPrefixSchema`'s strings): the placement is admitted only where it
 * is exactly the policy's `proxy_path_prefix`, a target without one only where
 * the policy names none, and it is never recorded.
 */
export interface ProxyTarget {
  method: string;
  origin: string;
  path: string;
  plainOrigin?: string;
  pathPrefix?: string;
}

/**
 * How a brokered request ended: the upstream status and whether the redaction changed the response, the code that ended it, or both with the code beside the status — a response whose body the upstream cut, or the proxy's redactor failed on, after its head was relayed.
 * A shape with a status may carry `headers`, the relayed response headers the lease's `keptHeaders` keep, each name in lower case; the engine filters them again by the policy it loaded.
 * Each shape may carry `tls`, what the upstream connection negotiated (`TlsWitness.facts()`), where one was made over TLS; facts that are no `TlsFacts` are left off the row.
 */
export type ProxyOutcome =
  | {
      status: number;
      sanitized: boolean;
      headers?: Readonly<Record<string, string>>;
      tls?: TlsFacts;
    }
  | { error: ErrorCode; tls?: TlsFacts }
  | {
      status: number;
      error: ErrorCode;
      sanitized: boolean;
      headers?: Readonly<Record<string, string>>;
      tls?: TlsFacts;
    };

/**
 * The credential `resolveForProxy` hands the egress proxy for one request: a
 * copy of the value the proxy owns and zero-fills after the swap, the handle's
 * pinned HTTP CA when one is stored, `plainHttp` when the request is served on
 * its plain reading, `pqKeyExchange` where the policy's `pq_key_exchange` holds
 * its upstream connection to TLS 1.3 with a hybrid post-quantum key exchange,
 * `keptHeaders`, the policy's `kept_response_headers` where it names any,
 * `pathPrefix`, the path placement's prefix it approved, only for a target that
 * carried one, and `complete`, which writes the request's one `secret.use` row
 * once the upstream exchange has ended — on the first call only; a later call,
 * or one after the vault sealed, does nothing.
 */
export interface ProxyLease {
  readonly value: Uint8Array;
  readonly caPem?: string;
  readonly plainHttp?: true;
  readonly pqKeyExchange?: true;
  readonly keptHeaders?: readonly string[];
  readonly pathPrefix?: string;
  complete(outcome: ProxyOutcome): void;
}

/** The primary Harpoc CA's handle (deployment model B, M4(ii)): a project-less vault-managed certificate. */
export const PROXY_CA_HANDLE = "secret://harpoc-ca";

/**
 * The classical Harpoc CA's handle: at most one EC P-384 CA beside an ML-DSA-65 primary, for a
 * consumer whose client cannot validate the primary's chain.
 */
export const PROXY_CA_CLASSICAL_HANDLE = "secret://harpoc-ca-classical";

/**
 * `createProxyCa`'s input, as `cert-manager`'s `createCa` returns it (two-tier): the
 * intermediate that signs the leaves, its PKCS#8 key, and the root that signed it — the root's
 * key was discarded at creation.
 */
export interface CreateProxyCaInput {
  certPem: string;
  keyPem: string;
  rootPem: string;
  /**
   * The hosts the proxy may terminate CONNECT for: required in both modes, stored with
   * the CA — the certificates carry them as `nameConstraints` unless `unconstrained`.
   */
  hosts: readonly string[];
  /** The certificates carry no `nameConstraints` (the fallback); the host list still bounds the proxy. */
  unconstrained?: boolean;
  /**
   * The classical CA beside the stored primary: EC P-384, of the primary's `hosts` and
   * `unconstrained`, ending no later than it. The primary itself otherwise.
   */
  classical?: boolean;
  /**
   * Replace a CA already stored: the old secret is revoked, then the new one imported. A
   * replaced primary takes the classical CA with it; a replaced classical CA goes alone.
   */
  force?: boolean;
}

/** What `createProxyCa` stored — the two certificates' expiries and fingerprints, never a key. */
export interface ProxyCaCreated {
  handle: string;
  hosts: string[];
  unconstrained: boolean;
  notAfter: number;
  fingerprint256: string;
  rootNotAfter: number;
  rootFingerprint256: string;
  keyAlgorithm: string;
  keyClass: KeyClass;
  replaced: boolean;
  /** The creation of a primary revoked a stored classical CA with it. */
  classicalRevoked: boolean;
}

/** What a revoke ended beside the secret it was asked for. */
export interface RevokeSecretResult {
  /**
   * The secret was the primary Harpoc CA and took a classical one with it that was not yet
   * revoked, expired or not; absent otherwise.
   */
  classicalRevoked?: true;
}

/**
 * The classical CA as `loadProxyCa({ classical: true })` finds it: `none` where none is stored
 * and where the stored one is not the loaded primary's or does not parse, `expired` where its own
 * end has passed.
 */
export type ProxyClassicalCa =
  | {
      state: "live";
      certPem: string;
      keyPem: Buffer;
      rootPem: string;
      keyAlgorithm: string;
      notAfter: number;
      fingerprint256: string;
    }
  | { state: "expired"; keyAlgorithm: string; notAfter: number }
  | { state: "none" };

/**
 * The CA the daemon hands the egress proxy (`loadProxyCa`): the intermediate, its key as the
 * PEM's bytes — the caller zero-fills them once `caSigner` has parsed them, a live classical
 * CA's too — and the root. In-process only, never serialized.
 */
export interface ProxyCaMaterial {
  certPem: string;
  keyPem: Buffer;
  rootPem: string;
  hosts: string[];
  unconstrained: boolean;
  keyAlgorithm: string;
  notAfter: number;
  fingerprint256: string;
  /** Only where the load asked for it. */
  classical?: ProxyClassicalCa;
}

/** The trust anchor (`proxyCaCertificate`) — the root — for `harpoc proxy ca export`. */
export interface ProxyCaCertificate {
  handle: string;
  certPem: string;
  notBefore: number;
  notAfter: number;
  fingerprint256: string;
}

/**
 * One stored CA as `proxyCaStatus` reads it, from public material alone. `not-served` is a
 * classical CA that `loadProxyCa` would not hand out beside the CA stored as the primary.
 */
export interface ProxyCaStatus {
  handle: string;
  role: "primary" | "classical";
  state: "live" | "expired" | "not-served";
  keyAlgorithm: string;
  keyClass: KeyClass;
  hosts: string[];
  unconstrained: boolean;
  notBefore: number;
  notAfter: number;
  fingerprint256: string;
  rootNotAfter: number;
  rootFingerprint256: string;
}

/**
 * What a new classical CA takes from the stored primary (`planClassicalProxyCa`): its hosts and
 * its constraint mode as they are, and an end it may reach but not pass.
 */
export interface ProxyClassicalCaPlan {
  hosts: string[];
  unconstrained: boolean;
  primaryNotAfter: number;
}

const PROXY_CA_ACTION = "proxy_ca_init";

interface ProxyCaKind {
  readonly role: ProxyCaStatus["role"];
  readonly handle: string;
  readonly name: string;
  readonly words: string;
  /** The refusal of a creation without a host. */
  readonly needsHosts: string;
  /** The refusal of a creation where a live secret that is no CA of this kind holds the CA's name. */
  readonly nameHeld: VaultText;
  /** The refusal of a certificate update of its secret. */
  readonly noUpdate: VaultText;
  /**
   * The `vault_meta` row holding the CA's host list beside its certificate row:
   * `{ secret_id, hosts, unconstrained }` as JSON, a classical CA's with `primary_id`, written in
   * the certificate row's transaction and replaced by the next `--force`. Additive, as M1's rows:
   * an older binary ignores it. The `vault.read` row of a read that finds no such CA has the same word as its `operation`.
   */
  readonly key: string;
}

const PRIMARY_CA: ProxyCaKind = {
  role: "primary",
  handle: PROXY_CA_HANDLE,
  name: "harpoc-ca",
  words: "the Harpoc CA",
  needsHosts:
    "the Harpoc CA needs at least one host (harpoc proxy ca init --name-constraints <host>)",
  nameHeld: vaultText`A secret that is no Harpoc CA holds the name harpoc-ca; harpoc secret delete secret://harpoc-ca frees it, --force does not`,
  noUpdate: vaultText`The Harpoc CA (secret://harpoc-ca) takes no certificate update; harpoc proxy ca init --force replaces the CA`,
  key: "proxy_ca",
};

const CLASSICAL_CA: ProxyCaKind = {
  role: "classical",
  handle: PROXY_CA_CLASSICAL_HANDLE,
  name: "harpoc-ca-classical",
  words: "the classical Harpoc CA",
  needsHosts: `the classical Harpoc CA needs at least one host: it takes the hosts of ${PROXY_CA_HANDLE}`,
  nameHeld: vaultText`A secret that is no Harpoc CA holds the name harpoc-ca-classical; harpoc secret delete secret://harpoc-ca-classical frees it, --force does not`,
  noUpdate: vaultText`The classical Harpoc CA (secret://harpoc-ca-classical) takes no certificate update; harpoc proxy ca init --classical --force replaces the CA`,
  key: "proxy_ca_classical",
};

const CLASSICAL_CA_ALGORITHM = "EC P-384";
/** The one algorithm of a primary that a classical CA stands beside. */
const CLASSICAL_CA_PRIMARY_ALGORITHM = "ML-DSA-65";

interface ProxyCaNames {
  hosts: string[];
  unconstrained: boolean;
}

interface ProxyCaMeta extends ProxyCaNames {
  secret_id: string;
  /** The primary a classical CA was made beside, the only one it is served beside. */
  primary_id?: string;
}

function readProxyCaMeta(raw: string | undefined): Partial<ProxyCaMeta> | undefined {
  if (raw === undefined) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  return parsed === null || typeof parsed !== "object" ? undefined : parsed;
}

function parseProxyCaMeta(raw: string | undefined, secretId: string): ProxyCaMeta | undefined {
  const meta = readProxyCaMeta(raw);
  if (
    meta === undefined ||
    meta.secret_id !== secretId ||
    !Array.isArray(meta.hosts) ||
    meta.hosts.length === 0 ||
    !meta.hosts.every((host) => typeof host === "string" && host.length > 0) ||
    typeof meta.unconstrained !== "boolean"
  ) {
    return undefined;
  }
  return {
    secret_id: meta.secret_id,
    hosts: [...meta.hosts],
    unconstrained: meta.unconstrained,
    primary_id: typeof meta.primary_id === "string" ? meta.primary_id : undefined,
  };
}

const isLiveSecret = (secret: Secret | undefined): secret is Secret =>
  secret !== undefined && secret.status !== SecretStatus.REVOKED;

function liveSecretNamedBy(store: SqliteStore, ca: ProxyCaKind): Secret | undefined {
  const id = readProxyCaMeta(store.getMeta(ca.key))?.secret_id;
  const secret = typeof id === "string" ? store.getSecret(id) : undefined;
  return isLiveSecret(secret) ? secret : undefined;
}

const isCaOfKind = (store: SqliteStore, ca: ProxyCaKind, secretId: string): boolean =>
  readProxyCaMeta(store.getMeta(ca.key))?.secret_id === secretId;

const isPrimaryCa = (store: SqliteStore, secretId: string): boolean =>
  isCaOfKind(store, PRIMARY_CA, secretId);

const proxyCaRowOf = (store: SqliteStore, secret: Secret): CertificateRow | undefined =>
  isVaultManagedCertificate(store, secret) ? store.getCertificate(secret.id) : undefined;

/**
 * The live classical CA's secret, named by its `vault_meta` row and never by its name, which a
 * secret of the user's own can hold; a row that names the primary or a secret without a
 * certificate row names none.
 */
function classicalCaSecret(store: SqliteStore): Secret | undefined {
  const secret = liveSecretNamedBy(store, CLASSICAL_CA);
  if (secret === undefined || isPrimaryCa(store, secret.id)) return undefined;
  return proxyCaRowOf(store, secret) === undefined ? undefined : secret;
}

interface ProxyCaRecord extends ProxyCaMeta {
  row: CertificateRow;
  certPem: string;
  rootPem: string;
}

/** A stored CA read and parsed without its key; its end is its row's, the certificate's where that holds none. */
interface StoredProxyCa extends ProxyCaRecord {
  cert: X509Certificate;
  keyAlgorithm: string;
  keyClass: KeyClass;
  notAfter: number;
}

function proxyCaRecordOf(
  ca: ProxyCaKind,
  secretId: string,
  row: CertificateRow | undefined,
  rawMeta: string | undefined,
): ProxyCaRecord {
  const meta = parseProxyCaMeta(rawMeta, secretId);
  if (
    row === undefined ||
    row.certificate_pem === null ||
    row.chain_pem === null ||
    meta === undefined
  ) {
    throw VaultError.certNotConfigured(ca.handle);
  }
  return { ...meta, row, certPem: row.certificate_pem, rootPem: row.chain_pem };
}

const storedCaUnread = (ca: ProxyCaKind, what: string): VaultError =>
  VaultError.certInvalid(`${ca.words}'s stored ${what} is not parseable`);

function parseStoredCa(ca: ProxyCaKind, pem: string, what: string): X509Certificate {
  try {
    return new X509Certificate(pem);
  } catch {
    throw storedCaUnread(ca, what);
  }
}

function storedProxyCa(ca: ProxyCaKind, record: ProxyCaRecord): StoredProxyCa {
  const cert = parseStoredCa(ca, record.certPem, "certificate");
  const key = describePublicKey(cert);
  if (key === null) throw storedCaUnread(ca, "certificate");
  return {
    ...record,
    cert,
    keyAlgorithm: keyAlgorithmLabel(key),
    keyClass: keyClassOf(key),
    notAfter: record.row.not_after ?? cert.validToDate.getTime(),
  };
}

function livePrimaryCa(
  secretId: string,
  row: CertificateRow | undefined,
  rawMeta: string | undefined,
): StoredProxyCa {
  const record = proxyCaRecordOf(PRIMARY_CA, secretId, row, rawMeta);
  const end = record.row.not_after;
  if (end !== null && end <= Date.now()) {
    throw VaultError.proxyCaExpired(new Date(end).toISOString());
  }
  return storedProxyCa(PRIMARY_CA, record);
}

function hasNamesOf(ca: ProxyCaNames, primary: ProxyCaNames): boolean {
  return (
    ca.unconstrained === primary.unconstrained &&
    ca.hosts.length === primary.hosts.length &&
    ca.hosts.every((host, index) => host === primary.hosts[index])
  );
}

/**
 * The one judgement of a stored classical CA, the load's and the status's. Its end is held against
 * the primary's here too: a vault can hold a certificate that `updateCertificate` gave either CA
 * after the creation, before it refused them.
 */
function classicalCaState(
  classical: StoredProxyCa,
  primary: StoredProxyCa | undefined,
): ProxyCaStatus["state"] {
  if (
    primary?.keyAlgorithm !== CLASSICAL_CA_PRIMARY_ALGORITHM ||
    classical.primary_id !== primary.secret_id ||
    classical.keyAlgorithm !== CLASSICAL_CA_ALGORITHM ||
    !hasNamesOf(classical, primary) ||
    classical.notAfter > primary.notAfter
  ) {
    return "not-served";
  }
  return classical.notAfter <= Date.now() ? "expired" : "live";
}

function assertPrimaryTakesClassicalCa(primary: StoredProxyCa): void {
  if (primary.keyAlgorithm !== CLASSICAL_CA_PRIMARY_ALGORITHM) {
    throw VaultError.invalidInput(
      `a classical Harpoc CA stands beside an ML-DSA-65 CA alone, and ${PROXY_CA_HANDLE} is of another algorithm; harpoc proxy ca init --force replaces it`,
    );
  }
}

const endsAfterPrimaryText = (primary: StoredProxyCa): string =>
  `the classical Harpoc CA cannot end after ${PROXY_CA_HANDLE}, which ends at ${new Date(primary.notAfter).toISOString()}`;

/** The lifetime a classical CA is asked for, a whole number of days, against what the primary leaves room for. */
function assertClassicalCaDays(days: number, primary: StoredProxyCa): void {
  if (primary.unconstrained && days > MAX_UNCONSTRAINED_CA_DAYS) {
    throw VaultError.invalidInput(
      `--days ${days}: the classical Harpoc CA is unconstrained as ${PROXY_CA_HANDLE} is, and an unconstrained CA lasts at most ${MAX_UNCONSTRAINED_CA_DAYS} days`,
    );
  }
  if (Date.now() + days * DAY_MS > primary.notAfter) {
    throw VaultError.invalidInput(`--days ${days}: ${endsAfterPrimaryText(primary)}`);
  }
}

/** A new classical CA's refusals beyond a CA's own (`proxyCaCertificatesOf`), before anything is revoked or stored. */
function assertClassicalCaBeside(
  ca: ProxyCaNames & { cert: X509Certificate; keyAlgorithm: string },
  primary: StoredProxyCa,
): void {
  assertPrimaryTakesClassicalCa(primary);
  if (ca.keyAlgorithm !== CLASSICAL_CA_ALGORITHM) {
    throw VaultError.certInvalid("the classical Harpoc CA's key is not an EC P-384 key");
  }
  if (!hasNamesOf(ca, primary)) {
    throw VaultError.invalidInput(
      `the classical Harpoc CA takes the hosts of ${PROXY_CA_HANDLE}, in their order, and its constraint mode`,
    );
  }
  if (ca.cert.validToDate.getTime() > primary.notAfter) {
    throw VaultError.invalidInput(endsAfterPrimaryText(primary));
  }
}

function proxyCaStatusOf(
  ca: ProxyCaKind,
  { stored, root }: { stored: StoredProxyCa; root: X509Certificate },
  state: ProxyCaStatus["state"],
): ProxyCaStatus {
  return {
    handle: ca.handle,
    role: ca.role,
    state,
    keyAlgorithm: stored.keyAlgorithm,
    keyClass: stored.keyClass,
    hosts: stored.hosts,
    unconstrained: stored.unconstrained,
    notBefore: stored.cert.validFromDate.getTime(),
    notAfter: stored.notAfter,
    fingerprint256: stored.cert.fingerprint256,
    rootNotAfter: root.validToDate.getTime(),
    rootFingerprint256: root.fingerprint256,
  };
}

function parseCaCertificate(ca: ProxyCaKind, pem: string, what: string): X509Certificate {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(pem);
  } catch {
    throw VaultError.certInvalid(`${ca.words}'s ${what} PEM is not parseable`);
  }
  if (!cert.ca) {
    throw VaultError.certInvalid(`${ca.words}'s ${what} is not a CA (basicConstraints CA:TRUE)`);
  }
  if (cert.validToDate.getTime() <= Date.now()) {
    throw VaultError.certExpired(`${ca.words}'s ${what}`);
  }
  return cert;
}

/**
 * `createProxyCa`'s pre-write checks, before an existing CA is revoked: the certificate's text is
 * within the import's cap; both certificates parse, are CAs and are unexpired; the root is
 * self-signed and signed the intermediate; the key is the intermediate's. Refusals name no key
 * material.
 */
function proxyCaCertificatesOf(
  ca: ProxyCaKind,
  input: CreateProxyCaInput,
): {
  cert: X509Certificate;
  root: X509Certificate;
  keyAlgorithm: string;
  keyClass: KeyClass;
} {
  assertCertificatePemFits(input.certPem);
  const root = parseCaCertificate(ca, input.rootPem, "root");
  if (!root.checkIssued(root) || !root.verify(root.publicKey)) {
    throw VaultError.certInvalid(`${ca.words}'s root is not self-signed`);
  }
  const cert = parseCaCertificate(ca, input.certPem, "certificate");
  if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) {
    throw VaultError.certInvalid(`${ca.words}'s certificate is not issued by its root`);
  }
  const named = describePublicKey(cert);
  if (named === null) {
    throw VaultError.certInvalid(`${ca.words}'s certificate PEM is not parseable`);
  }
  const key = privateKeyFromPem(input.keyPem);
  if (key === undefined) throw givenKeyUnread();
  if (!cert.checkPrivateKey(key)) throw VaultError.certPrivateKeyMismatch();
  return { cert, root, keyAlgorithm: keyAlgorithmLabel(named), keyClass: keyClassOf(named) };
}

/** A key a consumer's socket may serve: the secret, its handle, its policy and the derived public half. */
interface AgentSocketKey {
  secret: Secret;
  handle: string;
  policy: InjectionPolicy;
  publicKeyBlob: Buffer;
}

/** Told of a secret the agent socket's step leaves out: its id, the fault and the part read, in the words of a failed `secret.read` row. */
type LeftOut = (secretId: string, fault: VaultError, part: Record<string, string>) => void;

/** The codes that tell a secret's own stored text faulty. */
const STORED_TEXT_FAULTS: ReadonlySet<string> = new Set([
  ErrorCode.ENCRYPTION_ERROR,
  ErrorCode.VAULT_CORRUPTED,
]);
/** Those of its handle: its name can also decrypt to what is no name, and its project, a plain column, can hold what is none. */
const STORED_HANDLE_FAULTS: ReadonlySet<string> = new Set([
  ...STORED_TEXT_FAULTS,
  ErrorCode.INVALID_SECRET_NAME,
  ErrorCode.INVALID_PROJECT_NAME,
]);

/**
 * The v1.3 mail/WebSocket dispatch seams. Unlike the older injectors these
 * write no audit row of their own — they hand the engine a metadata-only
 * projection and the engine writes the `secret.use` row — so the engine holds
 * them behind the narrowest structural type that its dispatch needs. The real
 * injectors satisfy them as-is, and an engine test can substitute a plain
 * object (the `ImapClientLike` pattern the IMAP injector uses for its client).
 */
export type SmtpRunner = Pick<SmtpInjector, "run">;
export type ImapRunner = Pick<ImapInjector, "run">;
export type WebsocketExecutor = typeof executeWebsocketAction;
export type SftpExecutor = typeof executeSftpAction;
export type DockerExecutor = typeof executeDockerRegistryAction;

/** The ssh bootstrap's injector, as the engine reaches it: the Windows refusal, the client's version, its key exchanges, its key types, the one spawn. */
export interface SshBootstrapSeam {
  refuseVaultHost: typeof refuseWindowsVaultHost;
  refuseOldClient: typeof refuseUnsupportedSshClient;
  refuseClassicalClient: typeof refuseClientWithoutPqKex;
  refuseClientWithoutKeyType: typeof refuseClientWithoutKeyType;
  run: typeof runBootstrap;
}

/** The sftp render's injector, as the engine reaches it: the client's version read, its key exchanges, the one spawn. */
export interface SftpRenderSeam {
  refuseOldClient: (sshPath: string, envAllowlist: readonly string[]) => Promise<void>;
  refuseClassicalClient: typeof refuseClientWithoutPqKex;
  run: typeof runRender;
}

/** How an engine's keys were installed — the unlock-key slot is administered after a password unlock only. */
type UnlockMethod = "password" | "credential" | "session";

/** The unlock-key slot's `vault_meta` rows (design M1) — additive; a vault without them is not enrolled. */
const UNLOCK_KEY_META_KEYS = [
  "wrapped_kek_uk",
  "wrapped_kek_uk_iv",
  "wrapped_kek_uk_tag",
  "unlock_key_enrolled_at",
] as const;

interface UnlockedState {
  store: SqliteStore;
  kek: Uint8Array;
  jwtKey: Uint8Array;
  auditKey: Uint8Array;
  vaultId: string;
  secretManager: SecretManager;
  policyEngine: PolicyEngine;
  agentRegistry: AgentRegistry;
  auditLogger: AuditLogger;
  auditQuery: AuditQuery;
  httpInjector: HttpInjector;
  processInjector: ProcessInjector;
  mcpInjector: McpInjector;
  mcpRegistry: McpConnectionRegistry;
  databaseInjector: DatabaseInjector;
  sshInjector: SshInjector;
  gitInjector: GitInjector;
  smtpInjector: SmtpRunner;
  imapInjector: ImapRunner;
  websocketExecutor: WebsocketExecutor;
  sftpExecutor: SftpExecutor;
  dockerExecutor: DockerExecutor;
  sshBootstrap: SshBootstrapSeam;
  sftpRender: SftpRenderSeam;
}

const DAY_MS = 86_400_000;

/**
 * Engine-enforced ceiling for `renew_before_days`, matching the REST schema's
 * cap (certificateImportSchema): every import path — REST, SDK, CLI,
 * cert-manager issuance — funnels through `doImportCertificate`, so no stored
 * row can exceed it.
 */
const MAX_RENEW_BEFORE_DAYS = 365;

/**
 * The renewal scheduler's wide net (renewal-scheduler.ts): one leap year,
 * strictly greater than {@link MAX_RENEW_BEFORE_DAYS}, so no row can carry a
 * `renew_before_days` wide enough to fall outside the query it is then
 * filtered against.
 */
const EXPIRING_CERT_QUERY_DAYS = 366;

/**
 * The `create` refusal shared by `grantPolicy` and `setAgentPermissions`: both
 * write the same policy row, so the two paths must refuse it with one message.
 */
const CREATE_NOT_GRANTABLE_MESSAGE =
  "'create' cannot be granted per secret: a policy attaches to an existing secret. Use token scope (harpoc auth token --permissions create) instead";

/**
 * The refresh state of an OAuth row, derived from the stored expiry alone.
 * Shared by the per-secret status accessor and the expiring-token projection:
 * two derivations would eventually disagree about what `expiring_soon` means.
 */
function computeOAuthRefreshStatus(row: OAuthTokenRow): OAuthTokenStatus["refresh_status"] {
  const hasAccessToken = row.access_token_encrypted !== null;
  const hasRefreshToken = row.refresh_token_encrypted !== null;
  const expiresAt = row.access_token_expires_at;

  if (!hasRefreshToken) return "no_refresh_token";
  if (!hasAccessToken || (expiresAt !== null && expiresAt <= Date.now())) return "expired";
  if (expiresAt !== null && expiresAt <= Date.now() + 5 * 60 * 1000) return "expiring_soon";
  return "ok";
}

/** The warning of an expired session file's erase that failed, naming the unlink's errno code. */
function expiredEraseWarning(err: unknown): Error {
  return new Error(
    `the expired session file could not be erased (${eraseFailureCode(err) ?? "unknown error"})`,
  );
}

/** The warning of a failure path's erase of a session file that failed, naming the unlink's errno code. */
function sessionEraseWarning(err: unknown): Error {
  return new Error(
    `the session file could not be erased (${eraseFailureCode(err) ?? "unknown error"})`,
  );
}

/** The warning of a file-mode check whose read of the session file failed, naming the read's errno code. */
function sessionReadWarning(err: unknown): Error {
  return new Error(
    `skipping the session check: the session file could not be read (${readFailureCode(err) ?? "unknown error"})`,
  );
}

/**
 * How long an entry of the engine's open sets counts as a use in flight at the file-mode check,
 * from its registration: the longest use the product allows and one interval of the check.
 */
const USE_IN_FLIGHT_BOUND_MS = MAX_DOCKER_TIMEOUT_MS + SESSION_CLEANUP_INTERVAL_MS;

/** A set of the engine's open uses that keeps each entry's registration time. */
class OpenSet<T extends object> extends Set<T> {
  private readonly registeredAt = new WeakMap<T, number>();

  override add(entry: T): this {
    this.registeredAt.set(entry, Date.now());
    return super.add(entry);
  }

  /** Drop an entry's registration time: a use that has been ended, still awaiting its call, is no use in flight. */
  forgetRegistration(entry: T): void {
    this.registeredAt.delete(entry);
  }

  forgetRegistrations(): void {
    for (const entry of this) this.forgetRegistration(entry);
  }

  /** Whether an entry registered less than `USE_IN_FLIGHT_BOUND_MS` before `now` is still open. */
  holdsUseInFlight(now: number): boolean {
    for (const entry of this) {
      const since = this.registeredAt.get(entry);
      if (since !== undefined && now - since < USE_IN_FLIGHT_BOUND_MS) return true;
    }
    return false;
  }
}

/** Each value also as the URL parser writes a host: lower-cased and, where `domainToASCII` takes the value alone, percent-decoded and IDNA-mapped. */
function hostForms(values: readonly string[]): string[] {
  return values.flatMap((value) => {
    const ascii = domainToASCII(value);
    const forms = [value, value.toLowerCase()];
    return ascii !== "" && ascii !== value ? [...forms, ascii] : forms;
  });
}

/**
 * The attachments an SMTP action asked for, with unknown sizes. A failed
 * `secret.use` row is built from these: the injector returns its resolved
 * (read) attachment list on success only, and a refusal may have happened
 * before the first `stat`. Naming the attempted paths keeps the
 * exfiltration-relevant fact — which local files the caller tried to send — in
 * the trail; `attachment_total_bytes` is 0 meaning "not accounted": the
 * failure may have come before the first read or after some were read.
 */
function attemptedAttachments(action: SmtpAction): SmtpResolvedAttachment[] {
  const attachments: unknown = action.attachments;
  if (!Array.isArray(attachments)) return [];
  return (attachments as unknown[]).flatMap((spec) => {
    const path: unknown =
      typeof spec === "object" && spec !== null ? (spec as { path?: unknown }).path : undefined;
    return typeof path === "string" ? [{ path, bytes: 0 }] : [];
  });
}

/**
 * Every throw out of the SMTP injector is already a redacted `VaultError`
 * except a raw `node:fs` error from the attachment `realpath`/`stat`/`readFile` calls,
 * whose message carries the filesystem path. Remapped path-free here so no raw
 * error message reaches an interface boundary (`FILE_IO_ERROR` for an
 * unreadable attachment); a throw that carries no
 * system error `code` is not an attachment failure and goes to {@link toVaultError}.
 */
function mapSmtpThrow(err: unknown): VaultError {
  if (err instanceof VaultError) return err;
  if (typeof (err as { code?: unknown } | null | undefined)?.code === "string") {
    return new VaultError(ErrorCode.FILE_IO_ERROR, vaultText`an attachment could not be read`);
  }
  return toVaultError(err);
}

/**
 * Coerce any throw out of a v1.3 injector into a redacted `VaultError` so the
 * dispatch arm can audit-then-throw unconditionally. Every injector provably
 * throws only `VaultError`, so the fallback is the honest "shouldn't happen"
 * path: a non-`VaultError` becomes a generic, value-free `INTERNAL_ERROR` — the
 * failed `secret.use` row is still written (audit-every-denial made structural,
 * not reachability-dependent) and no raw error message crosses an interface
 * boundary. Kept distinct from {@link mapSmtpThrow}, whose `FILE_IO_ERROR`
 * mapping is specific to the SMTP attachment `stat`/`readFile` pair.
 */
function toVaultError(err: unknown): VaultError {
  if (isRecordedRefusal(err)) return err;
  return VaultError.internalError(vaultText`the injection context failed unexpectedly`);
}

function toUseError(err: unknown): VaultError {
  if (isRecordedRefusal(err)) return err;
  return VaultError.internalError(vaultText`the use failed unexpectedly`);
}

/** The exit of a path past its decrypt: the use path's pass with the value, read through a view of it. */
function leaveDecrypted(
  err: VaultError,
  value: Uint8Array | undefined,
  handle: string | undefined,
): VaultError {
  if (value === undefined) return err;
  return leaveError(err, [textOf(value)], { handle });
}

/** `err` where its code tells the secret's own stored text faulty; any other is thrown on. */
function storedFault(err: unknown, faults = STORED_TEXT_FAULTS): VaultError {
  if (err instanceof VaultError && faults.has(err.code)) return err;
  throw err;
}

/**
 * A stored configuration that does not parse: its secret's id and the issue paths are outside
 * text, stripped of the value the call decrypted.
 */
function configCorrupted(
  config: VaultText,
  secretId: string,
  value: Uint8Array | undefined,
  paths?: readonly string[],
): VaultError {
  const values = value === undefined ? [] : [textOf(value)];
  const id = outside(secretId, values);
  return VaultError.vaultCorrupted(
    paths === undefined
      ? vaultText`${config} for secret ${id} is not JSON`
      : vaultText`${config} for secret ${id} is malformed (${outside(paths.join(", "), values)})`,
  );
}

/** RFC 9110 § 5.6.2 `token`: a method the audit row can record as it stands. */
const HTTP_METHOD_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const MALFORMED_PROXY_TARGET =
  "Invalid proxy target: an https origin and a path without query or fragment";

/** A read of a proxied request's target or caller; one that throws is refused with `words` (the malformed target's unless given), its error dropped. */
function readProxyInput<T>(read: () => T, words: string = MALFORMED_PROXY_TARGET): T {
  try {
    return read();
  } catch {
    throw VaultError.invalidInput(words);
  }
}

/** A proxied request's target read once, each field, and the URL its TLS reading names; a malformed target is `INVALID_INPUT` before any row. */
function readProxyTarget(target: ProxyTarget): { read: ProxyTarget; url: URL } {
  const read = readProxyInput((): ProxyTarget => {
    const { method, origin, path, plainOrigin, pathPrefix } =
      (target as ProxyTarget | null) ?? ({} as ProxyTarget);
    return { method, origin, path, plainOrigin, pathPrefix };
  });
  const url = proxyTargetUrl(read);
  if (url === null || !isTargetPathPrefix(read.pathPrefix)) {
    throw VaultError.invalidInput(MALFORMED_PROXY_TARGET);
  }
  return { read, url };
}

/** A target's `pathPrefix`: absent, or a string `proxyPathPrefixSchema` takes — the policy's `null` is no prefix a target can carry. */
function isTargetPathPrefix(prefix: unknown): boolean {
  return (
    prefix === undefined ||
    (typeof prefix === "string" && proxyPathPrefixSchema.safeParse(prefix).success)
  );
}

/** The request detail of a proxied use's rows: the context, the method, the TLS reading's origin and the query-less path. */
function proxyRequestDetail(read: ProxyTarget): Record<string, unknown> {
  return { context: "proxy", method: read.method, origin: read.origin, path: read.path };
}

/** What the test of a proxied caller (`assertProxyCaller`) takes from its method: its refusal row's event type and detail, and its words. */
interface ProxyCallerTest {
  eventType: AuditEventType;
  detail: Record<string, unknown>;
  /** A field of the caller whose read throws. */
  unread: string;
  /** A caller marked `tokenless` that is no trusted socket's. */
  marked: string;
}

/** The words a proxied call's caller is refused in, with no row: none given, a field whose read throws, a caller marked `tokenless` that is no trusted socket's. */
interface ProxyCallerWords {
  readonly missing: string;
  readonly unread: string;
  readonly marked: string;
}

/**
 * Who runs a use's judgement: the use, whose rows are `secret.use` and which acts on what it
 * meets — it stamps a lazy expiry, ends a secret at a bootstrap mark and terminates the secret's
 * MCP child —, or the egress proxy's check (`checkForProxy`), whose rows are `secret.check` and
 * which reports each of them and acts on none; each refuses its caller in words naming itself.
 */
interface Judging {
  readonly eventType: AuditEventType;
  readonly acts: boolean;
  readonly words: ProxyCallerWords;
}

const BY_USE: Judging = {
  eventType: AuditEventType.SECRET_USE,
  acts: true,
  words: {
    missing: "resolveForProxy needs the token caller of the request",
    unread: MALFORMED_PROXY_TARGET,
    marked: "resolveForProxy needs a trusted socket's caller",
  },
};
const BY_CHECK: Judging = {
  eventType: AuditEventType.SECRET_CHECK,
  acts: false,
  words: {
    missing: "checkForProxy needs the caller of the request",
    unread: "checkForProxy needs a caller whose fields can be read",
    marked: "checkForProxy needs a trusted socket's caller",
  },
};

/** What the proxy's judgement (`judgeProxyRequest`) has learnt of a request, read by its caller's net: the detail its rows carry, the secret once resolved, the policy row's time once the grant has passed. */
interface ProxyJudged {
  request: Record<string, unknown>;
  secret?: Secret;
  policyUpdatedAt?: number;
}

/** A check's `policy_updated_at`, where the judgement reached the policy row. */
function policyTime(judged: ProxyJudged): { policy_updated_at?: number } {
  return judged.policyUpdatedAt === undefined ? {} : { policy_updated_at: judged.policyUpdatedAt };
}

/** A request the proxy's judgement admits: what the use goes on with, the CA pin of its TLS reading and the path placement's prefix it approved among it. */
interface ProxyAdmitted {
  secret: Secret;
  policy: InjectionPolicy;
  request: Record<string, unknown>;
  denied: Record<string, unknown>;
  attribution: AuditAttribution | undefined;
  plainHttp: boolean;
  caPem: string | undefined;
  pathPrefix: string | undefined;
}

/** What the steps before the proxy's judgement (`beginProxyCall`) hand it. */
interface ProxyCall {
  s: UnlockedState;
  read: ProxyTarget;
  url: URL;
  judged: ProxyJudged;
}

/**
 * The codes the proxy's judgement refuses a request with, each after its failed row: the check
 * answers them as its verdict and throws every other, as the use throws it.
 */
const PROXY_JUDGEMENT_REFUSALS: ReadonlySet<ErrorCode> = new Set<ErrorCode>([
  ErrorCode.AGENT_NOT_FOUND,
  ErrorCode.AGENT_INACTIVE,
  ErrorCode.INVALID_HANDLE,
  ErrorCode.SECRET_NOT_FOUND,
  ErrorCode.AMBIGUOUS_HANDLE,
  ErrorCode.ACCESS_DENIED,
  ErrorCode.CERT_VALUE_UNSUPPORTED,
  ErrorCode.SECRET_EXPIRED,
  ErrorCode.SECRET_REVOKED,
  ErrorCode.SECRET_VALUE_REQUIRED,
  ErrorCode.OAUTH_NOT_CONFIGURED,
  ErrorCode.RENDER_ONLY_KEY,
  ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
  ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT,
  ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED,
  ErrorCode.PROXY_PLACEHOLDER_DENIED,
  ErrorCode.URL_NOT_ALLOWED,
  ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
]);

/**
 * The URL a proxy target names, or null when it names none: an https
 * origin in the URL's own serialization and a path the parser keeps as given,
 * so the origin the allowlist judges, the row records and the proxy connects
 * to are one — on a plain lease `plainOrigin`, an http origin that
 * `plainTargetUrl` holds to its own serialization and the same path — and no
 * query, fragment or userinfo rides in.
 */
function proxyTargetUrl(target: ProxyTarget): URL | null {
  if (
    typeof target.method !== "string" ||
    typeof target.path !== "string" ||
    !HTTP_METHOD_TOKEN.test(target.method) ||
    !target.path.startsWith("/")
  ) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(target.path, target.origin);
  } catch {
    return null;
  }
  if (url.protocol !== "https:") return null;
  return url.origin === target.origin && url.pathname === target.path ? url : null;
}

function plainTargetUrl(target: ProxyTarget): URL | null {
  const tls = proxyTargetUrl(target);
  if (target.plainOrigin === undefined || tls === null) return null;
  let url: URL;
  try {
    url = new URL(target.path, target.plainOrigin);
  } catch {
    return null;
  }
  return url.protocol === "http:" &&
    url.origin === target.plainOrigin &&
    isPlainUpstreamHost(url.hostname) &&
    url.hostname === tls.hostname &&
    url.pathname === target.path
    ? url
    : null;
}

/**
 * An agent socket's caller (`agentSocketCaller`): an agent-type principal on
 * the `ssh_agent` interface carrying nothing that widens it — no project, no
 * admin flag — and no token's id, so the per-secret grants and the registry
 * gate always apply.
 */
function isAgentSocketCaller(caller: CallerContext | undefined): caller is CallerContext {
  return (
    caller !== undefined &&
    caller.principal_type === PrincipalType.AGENT &&
    caller.interface === "ssh_agent" &&
    caller.project === undefined &&
    caller.admin_scope === undefined &&
    caller.token_id === undefined
  );
}

/**
 * A trusted proxy socket's caller (`proxySocketCaller`): an agent-type
 * principal on the `proxy` interface, marked tokenless, holding at least one
 * secret-name pattern — an empty list restricts no name — and one of the two
 * ways it came in, and carrying nothing that widens it — no project, no admin
 * flag — and no token's id.
 */
function isProxySocketCaller(caller: CallerContext | undefined): caller is CallerContext {
  return (
    caller !== undefined &&
    caller !== null &&
    caller.principal_type === PrincipalType.AGENT &&
    caller.interface === "proxy" &&
    caller.tokenless === true &&
    Array.isArray(caller.secrets) &&
    caller.secrets.length > 0 &&
    isProxyTrustedBy(caller.trusted_by) &&
    caller.project === undefined &&
    caller.admin_scope === undefined &&
    caller.token_id === undefined
  );
}

/**
 * One reading of a token for the door (`verifyToken`) and for a call it has admitted
 * (`assertCallerHolds`), so that both answer one code at every instant: revoked, then expired.
 */
function assertTokenHolds(store: SqliteStore, jti: string, expiresAt: number | undefined): void {
  const now = Date.now();
  if (store.isTokenRevoked(jti, now)) throw VaultError.tokenRevoked();
  if (typeof expiresAt === "number" && expiresAt <= now) throw VaultError.tokenExpired();
}

/** Active and unexpired by the clock, the read-only twin of `assertUsable` an enumeration may apply. */
function isServableNow(secret: Secret): boolean {
  return isUsableNow(secret) && secret.type !== SecretType.OAUTH_TOKEN;
}

/** `assertUsable`'s rule without its throw and its lazy expiry: active and unexpired by the clock, an OAuth token's secret included. */
function isUsableNow(secret: Secret): boolean {
  return (
    secret.status === SecretStatus.ACTIVE &&
    (secret.expires_at === null || secret.expires_at > Date.now())
  );
}

/** The URL of an `https:` origin spelled as the URL parser spells it, or null. */
function httpsOriginUrl(origin: string): URL | null {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return null;
  }
  return url.protocol === "https:" && url.origin === origin ? url : null;
}

/**
 * What the egress proxy's answers kept of one secret's response headers for one
 * principal: the stored value the requests were made with (`version`, the
 * ciphertext's IV), the registration of the agent that made them (`agentId`,
 * `keptRecordAgentId`) and, in the order of their last write, each name's last
 * value, or `null` where that value was too long to keep and the name stands as
 * omitted. A `Map`, so no header name can act as a prototype key.
 */
interface KeptHeaderRecord {
  version: number;
  ctIv: string;
  agentId: string | null;
  names: Map<string, KeptResponseHeader | null>;
}

/** What a lease's close needs to write its answer's headers: the record's key, the stored value and the agent's registration it was resolved with, and the policy's entries as the engine loaded them. */
interface KeptHeaderDraw {
  key: string;
  version: number;
  ctIv: string;
  agentId: string | null;
  entries: readonly string[];
}

/** The key of a secret's record for a caller: the secret's id and the caller's principal, its type and id. */
function keptRecordKey(secretId: string, caller: CallerContext): string {
  return JSON.stringify([secretId, caller.principal_type, caller.principal_id]);
}

/**
 * The registration a caller's record belongs to: an agent's registry id, made
 * at each registration and kept through a deactivation, so an agent registered
 * again under a deleted one's name is another; `null` for an agent the registry
 * does not hold and for a `tool` or `user` caller, which has no registration —
 * its name is its identity.
 */
function keptRecordAgentId(registry: AgentRegistry, caller: CallerContext): string | null {
  if (caller.principal_type !== PrincipalType.AGENT) return null;
  return registry.findByName(caller.principal_id)?.id ?? null;
}

/** The record under `key` where it was drawn with the stored value `version` and `ctIv` name and by the registration `agentId` names; a record of another value or registration is forgotten. */
function currentKeptRecord(
  records: Map<string, KeptHeaderRecord>,
  key: string,
  version: number,
  ctIv: string,
  agentId: string | null,
): KeptHeaderRecord | undefined {
  const record = records.get(key);
  if (record === undefined) return undefined;
  if (record.version === version && record.ctIv === ctIv && record.agentId === agentId) {
    return record;
  }
  records.delete(key);
  return undefined;
}

/** Forget every record of the agent `name`, whatever the secret. */
function forgetKeptRecordsOfAgent(records: Map<string, KeptHeaderRecord>, name: string): void {
  for (const key of records.keys()) {
    const [, type, id] = JSON.parse(key) as [string, string, string];
    if (type === PrincipalType.AGENT && id === name) records.delete(key);
  }
}

/** Whether a value is a plain object: no array, its prototype `Object.prototype` or none. */
function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * The status of an answer and the own headers of it the policy's entries keep,
 * judged by the shared matcher alone and each name in lower case; a name whose
 * value is no text is read as not carried. Null for an outcome without a
 * status, for headers that are no plain object, for headers that keep none and
 * for a read that throws.
 */
function keptAnswerOf(
  outcome: ProxyOutcome,
  entries: readonly string[],
): { status: number; picked: [string, string][] } | null {
  try {
    if (!("status" in outcome) || !Number.isInteger(outcome.status)) return null;
    const headers: unknown = outcome.headers;
    if (!isPlainRecord(headers)) return null;
    const picked: [string, string][] = [];
    for (const [name, value] of Object.entries(headers)) {
      if (typeof value !== "string" || !keepsResponseHeader(entries, name)) continue;
      picked.push([name.toLowerCase(), value]);
    }
    return picked.length === 0 ? null : { status: outcome.status, picked };
  } catch {
    return null;
  }
}

/**
 * What an outcome says its upstream connection negotiated: the two members of
 * `TlsFacts` alone, and neither where one of them is not what that type holds,
 * the group has no version beside it or a read throws, so that the row is
 * written whatever the proxy handed over.
 */
function outcomeTlsFacts(outcome: ProxyOutcome): TlsFacts {
  try {
    const { tls_version: version, tls_group: group } = (outcome.tls ?? {}) as Record<
      keyof TlsFacts,
      unknown
    >;
    if (version !== "TLSv1.2" && version !== "TLSv1.3") return {};
    if (group === undefined) return { tls_version: version };
    if (typeof group !== "string" || !TLS_GROUP_NAME_PATTERN.test(group)) return {};
    return { tls_version: version, tls_group: group };
  } catch {
    return {};
  }
}

/** The UTF-8 bytes an entry counts against `MAX_KEPT_RESPONSE_HEADER_BYTES`: its name, and its value where kept. */
function keptEntryBytes(name: string, header: KeptResponseHeader | null): number {
  return (
    Buffer.byteLength(name, "utf8") +
    (header === null ? 0 : Buffer.byteLength(header.value, "utf8"))
  );
}

/**
 * The oldest entries out until at most `MAX_KEPT_RESPONSE_HEADERS` names are
 * kept, as many stand as omitted, and the names with the kept values hold at
 * most `MAX_KEPT_RESPONSE_HEADER_BYTES`: past a count the oldest of its kind
 * goes, past the bytes the oldest of either.
 */
function trimKeptRecord(names: Map<string, KeptResponseHeader | null>): void {
  let kept = 0;
  let omitted = 0;
  let bytes = 0;
  for (const [name, header] of names) {
    if (header === null) omitted += 1;
    else kept += 1;
    bytes += keptEntryBytes(name, header);
  }
  for (const [name, header] of names) {
    if (
      kept <= MAX_KEPT_RESPONSE_HEADERS &&
      omitted <= MAX_KEPT_RESPONSE_HEADERS &&
      bytes <= MAX_KEPT_RESPONSE_HEADER_BYTES
    ) {
      return;
    }
    const overKind = header === null ? omitted : kept;
    if (bytes <= MAX_KEPT_RESPONSE_HEADER_BYTES && overKind <= MAX_KEPT_RESPONSE_HEADERS) continue;
    names.delete(name);
    bytes -= keptEntryBytes(name, header);
    if (header === null) omitted -= 1;
    else kept -= 1;
  }
}

/**
 * Write one answer's kept headers into the record its draw names, after the
 * lease's row: a record of another stored value or registration forgotten
 * first, then each name, in the answer's order, moved to the end with its
 * value, the answer's time and status — or as omitted where its value passes
 * `MAX_KEPT_RESPONSE_HEADER_VALUE_BYTES` —, the oldest entries out past the
 * bounds. A name whose entry alone passes `MAX_KEPT_RESPONSE_HEADER_BYTES` is
 * kept nowhere. An answer that keeps none changes nothing.
 */
function keepAnswerHeaders(
  records: Map<string, KeptHeaderRecord>,
  draw: KeptHeaderDraw,
  outcome: ProxyOutcome,
): void {
  if (draw.entries.length === 0) return;
  const answer = keptAnswerOf(outcome, draw.entries);
  if (answer === null) return;
  let record = currentKeptRecord(records, draw.key, draw.version, draw.ctIv, draw.agentId);
  if (record === undefined) {
    record = { version: draw.version, ctIv: draw.ctIv, agentId: draw.agentId, names: new Map() };
    records.set(draw.key, record);
  }
  const at = Date.now();
  for (const [name, value] of answer.picked) {
    record.names.delete(name);
    const header =
      Buffer.byteLength(value, "utf8") > MAX_KEPT_RESPONSE_HEADER_VALUE_BYTES
        ? null
        : { value, at, status: answer.status };
    if (keptEntryBytes(name, header) > MAX_KEPT_RESPONSE_HEADER_BYTES) continue;
    record.names.set(name, header);
    trimKeptRecord(record.names);
  }
}

/**
 * A record as a read serves it: every name the policy's entries no longer keep
 * forgotten first, each kept value a copy; `Object.fromEntries` defines each
 * name as an own property, so no name reaches a prototype.
 */
function servedKeptHeaders(
  record: KeptHeaderRecord | undefined,
  entries: readonly string[],
): KeptResponseHeaders {
  const headers: [string, KeptResponseHeader][] = [];
  const omitted: string[] = [];
  for (const [name, header] of record?.names ?? []) {
    if (!keepsResponseHeader(entries, name)) {
      record?.names.delete(name);
      continue;
    }
    if (header === null) omitted.push(name);
    else headers.push([name, { ...header }]);
  }
  return { headers: Object.fromEntries(headers), omitted };
}

/** The block's key lines read with their list; a line that does not parse is corruption. */
function parseBlockKeys(lines: readonly string[], types: readonly string[]): SshPublicKey[] {
  const keys = parseSshPublicKeys(lines, types);
  if (keys === null) throw VaultError.vaultCorrupted("an ssh_bootstrap key line does not parse");
  return keys;
}

/** The block as a policy.grant row records it: every key line as its fingerprint. */
function bootstrapBlockDetail(block: SshBootstrapPolicy | null): Record<string, unknown> | null {
  if (block === null) return null;
  const fingerprints = (lines: readonly string[], types: readonly string[]): string[] =>
    parseBlockKeys(lines, types).map((key) => sshKeyFingerprint(key.blob));
  return {
    host: block.host,
    port: block.port,
    user: block.user,
    host_keys: fingerprints(block.host_keys, SSH_HOST_KEY_TYPES),
    install_keys: fingerprints(block.install_keys, SSH_INSTALL_KEY_TYPES),
    sudoers: block.sudoers,
  };
}

/** The render field as a policy.grant row records it: a host key as its fingerprint, a template as its slots and the entry's digest. */
function renderPolicyDetail(render: RenderPolicy): {
  entries: RenderEntryDetail[];
  approvals: RenderApproval[];
} {
  return { entries: render.entries.map(renderEntryDetail), approvals: render.approvals };
}

/**
 * The injection-policy fields added after the baseline, each with its read-side
 * default: a stored blob that lacks the key reads the default, made anew for
 * each read; a present value, `null` included, goes to the strict parse.
 */
const POLICY_READ_DEFAULTS: ReadonlyArray<readonly [keyof InjectionPolicy, () => unknown]> = [
  ["strict_tree_exit", () => false],
  // `proxy` off is the opt-in withheld: the proxy refuses the placeholder.
  ["proxy", () => false],
  // `ssh_agent_socket` off is the opt-in withheld: the socket neither lists nor signs.
  ["ssh_agent_socket", () => false],
  ["local_dirs", () => []],
  ["ssh_bootstrap", () => null],
  ["render", () => ({ entries: [], approvals: [] })],
  ["kept_response_headers", () => []],
  ["proxy_path_prefix", () => null],
  ["pq_key_exchange", () => false],
];

const PQ_KEY_EXCHANGE_WITH_AGENT_SOCKET = "pq_key_exchange cannot stand beside ssh_agent_socket";

const SSH_BOOTSTRAP_PASSWORD_MAX_BYTES = 1023;

const SSH_PASSWORD_SHAPE_REFUSED = vaultText`the stored value cannot be an ssh password: it is empty, is no UTF-8 text, holds a line break or a NUL byte, or is longer than 1023 bytes`;

/** Whether a stored value can be the bootstrap's password: one line of UTF-8 text without a NUL byte, 1 to 1023 bytes. */
function isSshPassword(value: Uint8Array): boolean {
  if (value.length === 0 || value.length > SSH_BOOTSTRAP_PASSWORD_MAX_BYTES) return false;
  if (value.includes(0x0d) || value.includes(0x0a) || value.includes(0x00)) return false;
  const view = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  const again = Buffer.from(view.toString("utf8"), "utf8");
  try {
    return again.equals(view);
  } finally {
    wipeBuffer(again);
  }
}

/** What the judgement of a bootstrap action hands its run: the block's parsed keys, the opt-in asked, the resolved client and the row form `B`. */
interface BootstrapPlan {
  block: SshBootstrapPolicy;
  installKey: SshPublicKey;
  hostKeys: SshPublicKey[];
  sudoers: boolean;
  sshPath: string;
  pqKex: readonly SshPqKex[];
  detail: Record<string, unknown>;
}

/** The claim's transaction, as the call reads it after the commit. */
type BootstrapClaim =
  | { kind: "taken" }
  | { kind: "unusable"; current: Secret | undefined }
  | { kind: "refused"; error: VaultError; endsSecret: boolean };

/** What refuses a caller at a judgement: the answer, and what the failed row holds beside the site's own detail. */
interface CallerRefusal {
  readonly answer: VaultError;
  readonly row: { readonly required_permission?: Permission; readonly error: ErrorCode };
}

/** A use from its value block on: what its row records where it is ended, and whether a row of it is written. */
interface OpenUse extends UseMark {
  secretId: string;
  handle: string;
  detail: Record<string, unknown>;
  /** The call's attribution, holding `use: this`. */
  attribution: AuditAttribution;
  logger: AuditLogger;
  abort: AbortController;
}

/** An ended use goes no further; a second judgement asks it of the first one's registration, under which it runs. */
function assertNotEnded(use: OpenUse | undefined): void {
  if (use?.ending !== undefined) throw use.ending;
}

/** What one `useSecret` call keeps over its judgements. */
interface UseCall {
  /**
   * The call's registration, from its first value block until it returns. A second judgement runs
   * under it until it registers anew, so that a wipe finds the use in flight at every moment.
   */
  use?: OpenUse;
}

/** The rows a use's state was read from, or those the store holds now. */
interface StateRows {
  secret?: Secret;
  token?: OAuthTokenRow;
  policy?: InjectionPolicyRow;
  mcp?: McpServerRow;
}

/** What tells two readings of a secret's state apart: each write draws its row's IV anew, and nothing here is decrypted. */
function stateMark({ secret, token, policy, mcp }: StateRows): string {
  const drawn = (iv: Uint8Array | null | undefined): string | null =>
    iv ? Buffer.from(iv).toString("hex") : null;
  return JSON.stringify([
    secret?.status,
    secret?.expires_at,
    drawn(secret?.ct_iv),
    drawn(token?.access_token_iv),
    drawn(policy?.policy_iv),
    drawn(mcp?.config_iv),
  ]);
}

const SPAWN_AUDIT_KEYS: Record<keyof SpawnAuditFields, true> = {
  exit_code: true,
  timed_out: true,
  truncated: true,
  network_isolation: true,
  isolation_mechanism: true,
  fs_isolation: true,
  fs_isolation_mechanism: true,
  descendant_sweep: true,
  tree_kill: true,
  strict_tree_exit: true,
};

export type SpawnAuditKeyRecord = typeof SPAWN_AUDIT_KEYS;

function spawnAuditDetail(spawn: BootstrapOutcome["spawn"]): Record<string, unknown> {
  const given: Partial<SpawnAuditFields> = spawn ?? {};
  const picked: Record<string, unknown> = {};
  for (const key of Object.keys(SPAWN_AUDIT_KEYS) as (keyof SpawnAuditKeyRecord)[]) {
    if (given[key] !== undefined) picked[key] = given[key];
  }
  return picked;
}

/** The outcome's row: `B`, what the outcome was, whether the secret ended, the spawn seam's fields. */
function bootstrapOutcomeDetail(
  detail: Record<string, unknown>,
  outcome: BootstrapOutcome,
  ended: boolean,
  markGone: boolean,
): Record<string, unknown> {
  const said =
    outcome.kind === "done"
      ? { key: outcome.key, drop_in: outcome.sudoers }
      : outcome.kind === "refused" && outcome.status !== undefined
        ? { error: outcome.error.code, drop_in: outcome.status.dropIn, key: outcome.status.key }
        : outcome.kind === "refused" || outcome.kind === "not_spawned"
          ? { error: outcome.error.code }
          : { error: ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED };
  return {
    ...detail,
    outcome: outcome.kind,
    ...said,
    secret_ended: ended,
    ...(markGone ? { mark: "gone" } : {}),
    ...spawnAuditDetail(outcome.spawn),
  };
}

/** An sftp render's request, each field read once from the action. */
interface RenderRequest {
  entry: unknown;
  timeoutMs: unknown;
}

/** What a render's judgement hands its run: the entry as loaded, its parsed template and distinct slots, its digest, the resolved client and the row form `R`. */
interface JudgedEntry {
  entry: RenderEntry;
  template: RenderTemplate;
  slots: string[];
  digest: string;
  sshPath: string;
  hybridPins: boolean;
  row: Record<string, unknown>;
}

/** A judged slot: its handle, the id the judgement found, and the three flags its policy hands the call. */
interface JudgedSlot {
  handle: string;
  id: string;
  fsIsolation: boolean;
  strictTreeExit: boolean;
  pqKeyExchange: boolean;
}

/** What a render's rows record: `K`'s fields and, where one slot failed or a seal ended the call, the code on the slots' rows. */
interface RenderRecord {
  written: RenderWritten;
  flags: { network_isolation: boolean; fs_isolation: boolean };
  spawn?: Record<string, unknown>;
  error?: ErrorCode;
  reason?: RenderFailureReason;
  slotError?: (slotId: string) => ErrorCode | undefined;
  /** The secret whose `use` grant was gone at the second judgement: its row names the permission. */
  denied?: string;
}

const RENDER_SPAWN_AUDIT_KEYS: Record<
  Exclude<keyof RenderSpawnFields, "network_isolation" | "fs_isolation">,
  true
> = {
  descendant_sweep: true,
  tree_kill: true,
  strict_tree_exit: true,
  isolation_mechanism: true,
  fs_isolation_mechanism: true,
};

export type RenderSpawnAuditKeyRecord = typeof RENDER_SPAWN_AUDIT_KEYS;

/** The five result-derived fields of a render's spawn, taken by name. */
function renderSpawnDetail(spawn: RenderSpawnFields): Record<string, unknown> {
  const picked: Record<string, unknown> = {};
  for (const key of Object.keys(RENDER_SPAWN_AUDIT_KEYS) as (keyof RenderSpawnAuditKeyRecord)[]) {
    if (spawn[key] !== undefined) picked[key] = spawn[key];
  }
  return picked;
}

/**
 * A slot value's text, where the value fits the template: 1 to
 * `MAX_RENDER_VALUE_BYTES` bytes of UTF-8 without a NUL, and beside other text
 * only of the mixed class; `undefined` for a value that does not.
 */
function renderValueText(value: Uint8Array, single: boolean): string | undefined {
  if (value.length === 0 || value.length > MAX_RENDER_VALUE_BYTES || value.includes(0x00)) {
    return undefined;
  }
  const view = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  const text = view.toString("utf8");
  const again = Buffer.from(text, "utf8");
  try {
    if (!again.equals(view)) return undefined;
  } finally {
    wipeBuffer(again);
  }
  return single || RENDER_MIXED_VALUE_REGEX.test(text) ? text : undefined;
}

/** The rendered file in one buffer: the template's pieces and each occurrence's value bytes, in the template's order. */
function renderContent(
  template: RenderTemplate,
  slots: readonly string[],
  values: readonly Uint8Array[],
): Buffer {
  const occurrences = template.slots.map((handle) => values[slots.indexOf(handle)] as Uint8Array);
  let length = 0;
  for (const piece of template.pieces) length += Buffer.byteLength(piece, "utf8");
  for (const value of occurrences) length += value.length;
  const content = Buffer.alloc(length);
  let offset = content.write(template.pieces[0] as string, 0, "utf8");
  occurrences.forEach((value, i) => {
    content.set(value, offset);
    offset += value.length;
    offset += content.write(template.pieces[i + 1] as string, offset, "utf8");
  });
  return content;
}

/**
 * A render's attribution: the call's own, marked at each slot's policy the render reads that holds
 * `pq_key_exchange`. The use path keeps it, so that its net's row behind such a read has the mark too.
 */
interface RenderAttribution {
  current: () => AuditAttribution | undefined;
  underPolicy: (policy: InjectionPolicy) => void;
}

/** What an sftp render's call reaches of its engine: the call's arguments, the engine's holds and registered renders, and its private steps bound to the call. */
interface RenderEngine {
  readonly s: UnlockedState;
  readonly handle: string;
  readonly request: RenderRequest;
  readonly secret: Secret;
  readonly policy: InjectionPolicy;
  readonly attribution: RenderAttribution;
  readonly renderHolds: Set<string>;
  readonly openRenders: Set<() => void>;
  readonly holdsCallKeys: () => boolean;
  readonly auditUse: (secretId: string, detail: Record<string, unknown>, success: boolean) => void;
  readonly judgeSlot: (
    slotHandle: string,
    key: { id: string; handle: string; entry: string; digest: string },
  ) => Promise<JudgedSlot>;
  readonly callerRefusal: (
    secretId: string,
    handle: string,
    onHolds: () => void,
  ) => CallerRefusal | undefined;
}

/** A render from its hold to its wipe: the judged entry, the hold, and what the wipe zeroes, empties and drops. */
interface HeldRender extends RenderEngine {
  readonly judged: JudgedEntry;
  readonly hold: string;
  readonly decrypted: Uint8Array[];
  readonly redact: string[];
  content: Buffer | undefined;
  seal: (() => void) | undefined;
}

/** An sftp render's steps: the hold, the slots' judgement and the wipe act on the held state; from the rows' writer on, one instance holds the call's rows, control and answer. */
class RenderCall {
  private readonly held: HeldRender;
  private readonly slots: JudgedSlot[];
  private readonly handed: InjectionPolicy;
  private readonly flags: RenderRecord["flags"];
  private readonly slotRow: Record<string, unknown>;
  private readonly abort: AbortController;
  private readonly control: RenderControl;
  private open: boolean;
  private sealed: boolean;
  private answer: VaultError | undefined;
  private pqKex: readonly SshPqKex[] = [];
  private hybridListing: HybridListing | undefined;

  static hold(engine: RenderEngine, judged: JudgedEntry): HeldRender {
    const { entry } = judged;
    const holdHost = asciiLowerCase(entry.host).replace(/\.+$/, "");
    const hold = `${holdHost}:${String(entry.port)}:${entry.path}`;
    if (engine.renderHolds.has(hold)) {
      const err = VaultError.renderInFlight();
      engine.auditUse(engine.secret.id, { ...judged.row, error: err.code }, false);
      throw err;
    }
    engine.renderHolds.add(hold);
    return {
      ...engine,
      judged,
      hold,
      decrypted: [],
      redact: [],
      content: undefined,
      seal: undefined,
    };
  }

  static async judgeSlots(held: HeldRender): Promise<JudgedSlot[]> {
    const key = {
      id: held.secret.id,
      handle: held.handle,
      entry: held.judged.entry.name,
      digest: held.judged.digest,
    };
    const slots: JudgedSlot[] = [];
    for (const slotHandle of held.judged.slots) {
      slots.push(await held.judgeSlot(slotHandle, key));
    }
    return slots;
  }

  constructor(held: HeldRender, slots: JudgedSlot[]) {
    this.held = held;
    this.slots = slots;
    const { policy } = held;
    const { entry } = held.judged;
    this.handed = {
      ...policy,
      fs_isolation: policy.fs_isolation || slots.some((slot) => slot.fsIsolation),
      strict_tree_exit: policy.strict_tree_exit || slots.some((slot) => slot.strictTreeExit),
      pq_key_exchange: policy.pq_key_exchange || slots.some((slot) => slot.pqKeyExchange),
    };
    this.flags = {
      network_isolation: this.handed.network_isolation,
      fs_isolation: this.handed.fs_isolation,
    };
    this.slotRow = {
      context: "sftp",
      operation: "render",
      entry: entry.name,
      key: held.handle,
      host: entry.host,
      port: entry.port,
      user: entry.user,
      remote_path: entry.path,
    };
    this.abort = new AbortController();
    this.control = { signal: this.abort.signal, written: "no" };
    this.open = true;
    this.sealed = false;
  }

  private writeRows(record: RenderRecord): void {
    const { s, secret, judged } = this.held;
    const success = record.error === undefined;
    const lacked = (id: string) => (id === record.denied ? { required_permission: "use" } : {});
    s.store.transaction(() => {
      this.held.auditUse(
        secret.id,
        {
          ...judged.row,
          slots: judged.slots,
          written: record.written,
          ...record.flags,
          ...record.spawn,
          ...lacked(secret.id),
          ...(record.error === undefined ? {} : { error: record.error }),
          ...(record.reason === undefined ? {} : { reason: record.reason }),
        },
        success,
      );
      for (const slot of this.slots) {
        const error = record.slotError?.(slot.id);
        this.held.auditUse(
          slot.id,
          {
            ...this.slotRow,
            ...record.flags,
            ...lacked(slot.id),
            ...(error === undefined ? {} : { error }),
          },
          success,
        );
      }
    });
  }

  private close(): boolean {
    if (!this.open) return false;
    this.open = false;
    if (this.held.seal !== undefined) this.held.openRenders.delete(this.held.seal);
    return true;
  }

  private sealRender(): void {
    if (!this.close()) return;
    this.sealed = true;
    this.abort.abort();
    try {
      this.writeRows({
        written: this.control.written,
        flags: this.flags,
        error: ErrorCode.VAULT_LOCKED,
        slotError: () => ErrorCode.VAULT_LOCKED,
      });
    } catch {
      // The wipe goes on: a failed write must not keep the keys in memory.
    }
  }

  private exit(err: VaultError): VaultError {
    const answer = leaveFixed(err, { handle: this.held.handle });
    this.answer = answer;
    return answer;
  }

  private record(outcome: RenderRecord): boolean {
    if (!this.close()) return false;
    try {
      this.writeRows(outcome);
    } catch (auditErr) {
      throw this.exit(
        auditErr instanceof VaultError
          ? auditErr
          : VaultError.internalError(vaultText`the audit write failed unexpectedly`),
      );
    }
    return true;
  }

  private fail(outcome: RenderRecord, err: VaultError): VaultError {
    this.record(outcome);
    return this.exit(err);
  }

  private afterWait(): void {
    if (!this.held.holdsCallKeys()) {
      this.sealRender();
      throw VaultError.vaultLocked();
    }
  }

  private async decryptBound(target: string, id: string): Promise<Uint8Array> {
    let resolved: string | undefined;
    let value: Uint8Array;
    try {
      value = await this.held.s.secretManager.getSecretValue(target, (found) => {
        resolved = found;
      });
    } catch (err) {
      this.afterWait();
      throw resolved !== undefined && resolved !== id ? VaultError.secretRevoked() : err;
    }
    this.held.decrypted.push(value);
    this.afterWait();
    if (resolved !== id) throw VaultError.secretRevoked();
    return value;
  }

  /**
   * The client's own lists, before anything is decrypted for it: its exchanges under a requirement
   * of the key's policy or a slot's, its key types where every pin of the entry is a hybrid key.
   */
  async judgeClient(): Promise<void> {
    const { s, secret, judged, policy } = this.held;
    if (!this.handed.pq_key_exchange && !judged.hybridPins) return;
    try {
      if (this.handed.pq_key_exchange) {
        this.pqKex = await s.sftpRender.refuseClassicalClient(judged.sshPath, policy.env_allowlist);
      }
      if (judged.hybridPins) {
        const { sshPath } = judged;
        this.hybridListing = await readHybridListing(sshPath, policy.env_allowlist);
        await refuseClientWithoutKeyType(
          sshPath,
          policy.env_allowlist,
          null,
          true,
          this.hybridListing,
        );
      }
    } catch (err) {
      if (!this.held.holdsCallKeys()) throw VaultError.vaultLocked();
      if (err instanceof VaultError) {
        this.held.auditUse(secret.id, { ...judged.row, error: err.code }, false);
      }
      throw err;
    }
    if (!this.held.holdsCallKeys()) throw VaultError.vaultLocked();
  }

  register(): void {
    const seal = (): void => {
      this.sealRender();
    };
    this.held.seal = seal;
    this.held.openRenders.add(seal);
  }

  async decryptKey(): Promise<Uint8Array> {
    const { s, handle, secret, attribution } = this.held;
    try {
      return await this.decryptBound(handle, secret.id);
    } catch (err) {
      if (this.sealed) throw VaultError.vaultLocked();
      const refused = toUseError(err);
      this.record({ written: this.control.written, flags: this.flags, error: refused.code });
      this.answer = refused;
      await s.mcpRegistry.terminate(secret.id, "secret_unusable", attribution.current());
      throw refused;
    }
  }

  async decryptSlots(): Promise<Uint8Array[]> {
    const { s, attribution } = this.held;
    const values: Uint8Array[] = [];
    for (const slot of this.slots) {
      try {
        values.push(await this.decryptBound(slot.handle, slot.id));
      } catch (err) {
        if (this.sealed) throw VaultError.vaultLocked();
        const code = errorCodeOf(err);
        const refused = this.fail(
          {
            written: this.control.written,
            flags: this.flags,
            error: ErrorCode.RENDER_SLOT_REFUSED,
            slotError: (id) => (id === slot.id ? code : undefined),
          },
          VaultError.renderSlotRefused(),
        );
        await s.mcpRegistry.terminate(slot.id, "secret_unusable", attribution.current());
        throw refused;
      }
    }
    return values;
  }

  /**
   * The caller judged again behind the last decrypt, on the key and on each slot. It answers in the
   * same turn, so that nothing comes between the answer and the run: `undefined` where the caller
   * may go on, else what to throw.
   */
  judgeAgain(): Promise<unknown> | undefined {
    this.afterWait();
    const { secret, handle } = this.held;
    for (const { id, handle: target } of [{ id: secret.id, handle }, ...this.slots]) {
      let holds = false;
      try {
        const refusal = this.held.callerRefusal(id, target, () => {
          holds = true;
        });
        if (refusal === undefined) continue;
        return this.refuseCaller(refusal.answer, refusal.row, id, holds);
      } catch (fault) {
        return this.refuseCaller(fault, { error: errorCodeOf(fault) }, id, holds);
      }
    }
    return undefined;
  }

  /**
   * The values wiped, the rows of such a refusal, or of a fault of the judgement's own read, then
   * the end of the child whose secret's grant it was, as at the first judgement. An ended caller and
   * the key's grant answer as there, unscanned as the key's own decrypt failure is; a slot's grant
   * answers `RENDER_SLOT_REFUSED`.
   */
  private async refuseCaller(
    thrown: unknown,
    row: CallerRefusal["row"],
    id: string,
    holds: boolean,
  ): Promise<unknown> {
    const { s, secret, attribution, decrypted } = this.held;
    for (const value of decrypted) wipeBuffer(value);
    const { error } = row;
    const outcome = {
      written: this.control.written,
      flags: this.flags,
      denied: row.required_permission === undefined ? undefined : id,
    };
    const onSlot = holds && id !== secret.id;
    let answer = thrown;
    if (onSlot) {
      answer = this.fail(
        {
          ...outcome,
          error: ErrorCode.RENDER_SLOT_REFUSED,
          slotError: (slotId) => (slotId === id ? error : undefined),
        },
        VaultError.renderSlotRefused(),
      );
    } else {
      this.record({ ...outcome, error });
      if (thrown instanceof VaultError) this.answer = thrown;
    }
    if (holds && (!onSlot || thrown instanceof VaultError)) {
      await s.mcpRegistry.terminate(id, "use_denied", attribution.current());
    }
    return answer;
  }

  compose(keyValue: Uint8Array, values: Uint8Array[]): { keyPem: string; content: Buffer } {
    const { judged } = this.held;
    const single = isSingleSlotTemplate(judged.template);
    const texts: string[] = [];
    for (const [i, slot] of this.slots.entries()) {
      const text = renderValueText(values[i] as Uint8Array, single);
      if (text === undefined) {
        throw this.fail(
          {
            written: this.control.written,
            flags: this.flags,
            error: ErrorCode.RENDER_VALUE_UNSUPPORTED,
            slotError: (id) => (id === slot.id ? ErrorCode.RENDER_VALUE_UNSUPPORTED : undefined),
          },
          VaultError.renderValueUnsupported(),
        );
      }
      texts.push(text);
    }
    const content = renderContent(judged.template, judged.slots, values);
    this.held.content = content;
    const keyPem = Buffer.from(keyValue.buffer, keyValue.byteOffset, keyValue.byteLength).toString(
      "utf8",
    );
    this.held.redact.push(
      keyPem,
      ...texts.filter((text) => text.length >= MIN_REDACTABLE_FRAGMENT),
    );
    return { keyPem, content };
  }

  async run(keyPem: string, content: Buffer): Promise<RenderRun> {
    const { s, request, judged } = this.held;
    try {
      return await s.sftpRender.run(
        {
          sshPath: judged.sshPath,
          entry: judged.entry,
          keyPem,
          content,
          redact: [...this.held.redact],
          timeoutMs:
            typeof request.timeoutMs === "number" ? request.timeoutMs : DEFAULT_SSH_TIMEOUT_MS,
          policy: this.handed,
          pqKex: this.pqKex,
          hybridListing: this.hybridListing,
        },
        this.control,
      );
    } catch (err) {
      this.afterWait();
      if (err instanceof VaultError) {
        throw this.fail({ written: this.control.written, flags: this.flags, error: err.code }, err);
      }
      throw this.fail(
        { written: this.control.written, flags: this.flags, error: ErrorCode.INTERNAL_ERROR },
        VaultError.internalError(vaultText`the injection context failed unexpectedly`),
      );
    }
  }

  read(run: RenderRun): void {
    this.afterWait();
    if (run.kind === "not_spawned") {
      throw this.fail(
        {
          written: this.control.written,
          flags:
            run.spawn === undefined
              ? this.flags
              : {
                  network_isolation: run.spawn.network_isolation,
                  fs_isolation: run.spawn.fs_isolation,
                },
          error: run.error.code,
        },
        run.error,
      );
    }
    const outcome: RenderRecord = {
      written: run.outcome.written,
      flags: {
        network_isolation: run.spawn.network_isolation,
        fs_isolation: run.spawn.fs_isolation,
      },
      spawn: renderSpawnDetail(run.spawn),
    };
    if (run.outcome.written !== "yes" || run.outcome.reason !== undefined) {
      throw this.fail(
        {
          ...outcome,
          error: ErrorCode.RENDER_FAILED,
          ...(run.outcome.reason === undefined ? {} : { reason: run.outcome.reason }),
        },
        VaultError.renderFailed(),
      );
    }
    if (!this.record(outcome)) throw VaultError.vaultLocked();
  }

  net(err: unknown): never {
    if (this.sealed) throw this.exit(VaultError.vaultLocked());
    if (this.answer !== undefined && err === this.answer) throw err;
    this.record({ written: this.control.written, flags: this.flags, error: errorCodeOf(err) });
    throw this.exit(
      isRecordedRefusal(err)
        ? err
        : VaultError.internalError(vaultText`the injection context failed unexpectedly`),
    );
  }

  static wipe(held: HeldRender): void {
    if (held.seal !== undefined) held.openRenders.delete(held.seal);
    for (const value of held.decrypted) wipeBuffer(value);
    held.content?.fill(0);
    held.redact.length = 0;
    held.renderHolds.delete(held.hold);
  }
}

/** The certificate counterpart of {@link computeOAuthRefreshStatus}. */
function computeCertificateRenewalStatus(row: CertificateRow): CertificateStatus["renewal_status"] {
  if (!row.certificate_pem || row.not_after === null) return "no_certificate";
  if (row.not_after <= Date.now()) return "expired";
  if (row.not_after <= Date.now() + renewalWindowMs(row)) return "expiring_soon";
  return "ok";
}

const givenKeyUnread = (): VaultError => VaultError.certInvalid("private key PEM is not parseable");
const storedKeyUnread = (): VaultError =>
  VaultError.vaultCorrupted("the stored certificate key does not parse");

function assertRenewBeforeDays(days: number | undefined): void {
  if (days === undefined) return;
  if (!Number.isInteger(days) || days < 1 || days > MAX_RENEW_BEFORE_DAYS) {
    throw VaultError.invalidInput(
      `renewBeforeDays must be an integer between 1 and ${MAX_RENEW_BEFORE_DAYS}`,
    );
  }
}

/** The one order of refusals of an update and of the check ahead of an ACME order. */
function updatableCertificate(store: SqliteStore, secretId: string): CertificateRow {
  const row = store.getCertificate(secretId);
  if (!row) throw VaultError.certNotConfigured();

  const secret = store.getSecret(secretId);
  if (!secret) throw VaultError.secretNotFound();
  if (secret.status === SecretStatus.REVOKED) throw VaultError.secretRevoked();
  for (const ca of [PRIMARY_CA, CLASSICAL_CA]) {
    if (isCaOfKind(store, ca, secretId)) throw VaultError.invalidInput(ca.noUpdate);
  }
  return row;
}

/** A certificate's private key and what names it; `unread` makes the refusal of a text that gives none. */
function namedKeyOf(
  pem: string,
  unread: () => VaultError,
): { key: KeyObject; descriptor: PublicKeyDescriptor } {
  const key = privateKeyFromPem(pem);
  const descriptor = key && describePublicKey(key);
  if (!key || !descriptor) throw unread();
  return { key, descriptor };
}

/** The stored certificate, a pending record's request's key in its place; undefined where the text does not parse. */
function certificateOrRequestKey(row: CertificateRow): X509Certificate | KeyObject | undefined {
  if (!row.certificate_pem) return requestPublicKey(row.csr_pem ?? "");
  try {
    return new X509Certificate(row.certificate_pem);
  } catch {
    return undefined;
  }
}

function certificateKeyStatus(
  row: CertificateRow,
): Pick<CertificateStatus, "key_algorithm" | "key_class"> {
  const named = certificateOrRequestKey(row);
  const descriptor = named && (describePublicKey(named) ?? describeKeyOfUnnamedCurve(named));
  if (!descriptor) return { key_algorithm: null, key_class: null };
  return { key_algorithm: keyAlgorithmLabel(descriptor), key_class: keyClassOf(descriptor) };
}

function certificateStatusOf(row: CertificateRow): CertificateStatus {
  return {
    secret_id: row.secret_id,
    subject: row.subject,
    issuer: row.issuer,
    not_before: row.not_before,
    not_after: row.not_after,
    auto_renew: row.auto_renew,
    renewal_status: computeCertificateRenewalStatus(row),
    ...certificateKeyStatus(row),
  };
}

/** What a re-key stores beside the new certificate, each in place of what the record held. */
interface CertificateRekey {
  privateKeyPem: string;
  csrPem: string;
  acmeAccountJson: string;
}

const CERTIFICATE_KEY_COLUMNS = [
  "private_key_encrypted",
  "private_key_iv",
  "private_key_tag",
] as const satisfies readonly (keyof CertificateRow)[];

/** By the stored bytes: each encryption draws its IV, so a key stored anew never reads as an earlier one. */
function holdSameKey(a: CertificateRow, b: CertificateRow): boolean {
  return CERTIFICATE_KEY_COLUMNS.every((column) => Buffer.compare(a[column], b[column]) === 0);
}

function holdsPendingFlow(secret: Secret | undefined): boolean {
  return secret?.type === SecretType.OAUTH_TOKEN && secret.status === SecretStatus.PENDING;
}

function pendingFlowRow(store: SqliteStore, secretId: string): OAuthTokenRow {
  const secret = store.getSecret(secretId);
  if (!secret) throw VaultError.secretNotFound();
  if (secret.type !== SecretType.OAUTH_TOKEN) throw VaultError.oauthNotConfigured();
  if (secret.status === SecretStatus.REVOKED) throw VaultError.secretRevoked();
  if (secret.status !== SecretStatus.PENDING) {
    throw VaultError.oauthFlowFailed("the secret is no longer pending");
  }
  const row = store.getOAuthToken(secretId);
  if (!row) throw VaultError.oauthNotConfigured();
  return row;
}

/** Made before the policy is read, so that the failed row says what the refresh had read when it threw. */
interface RefreshTls {
  pqKeyExchange: boolean;
  witness: TlsWitness;
}

function refreshTlsDetail({ pqKeyExchange, witness }: RefreshTls): Record<string, unknown> {
  return { ...(pqKeyExchange ? { pq_key_exchange: true } : {}), ...witness.facts() };
}

/** What `createOAuthSecret` answers, whether it created the secret or restarted its flow. */
interface OAuthSecretStart {
  handle: string;
  secretId: string;
  flowMark: string;
  pqKeyExchange: boolean;
}

/** The client id's IV, which every start of a flow draws anew: a restart's row never has the mark of the one before it. */
function flowMarkOf(clientIdIv: Uint8Array): string {
  return Buffer.from(clientIdIv).toString("base64url");
}

/** `flowMark` is unknown: a caller without the types can leave it out, and that must read as another start's. */
function isMarkOf(row: OAuthTokenRow, flowMark: unknown): boolean {
  if (typeof flowMark !== "string") return false;
  const stored = Buffer.from(flowMarkOf(row.client_id_iv));
  const presented = Buffer.from(flowMark);
  return stored.length === presented.length && timingSafeEqual(stored, presented);
}

function assertHoldsStart(store: SqliteStore, secretId: string, flowMark: unknown): void {
  if (!isMarkOf(pendingFlowRow(store, secretId), flowMark)) {
    throw VaultError.oauthFlowFailed("OAuth flow superseded");
  }
}

function rekeyedColumns(
  kek: Uint8Array,
  secretId: string,
  rekey: CertificateRekey,
): Parameters<SqliteStore["updateCertificate"]>[1] {
  const key = encryptText(kek, rekey.privateKeyPem, AAD_CERT_PRIVATE_KEY(secretId));
  const account = encryptText(kek, rekey.acmeAccountJson, AAD_CERT_ACME_ACCOUNT(secretId));
  return {
    csr_pem: rekey.csrPem,
    private_key_encrypted: key.ciphertext,
    private_key_iv: key.iv,
    private_key_tag: key.tag,
    acme_account_encrypted: account.ciphertext,
    acme_account_iv: account.iv,
    acme_account_tag: account.tag,
  };
}

const AUDIT_EVENT_TYPES: ReadonlySet<string> = new Set(Object.values(AuditEventType));
const PRINCIPAL_TYPES: ReadonlySet<string> = new Set(Object.values(PrincipalType));
const AGENT_STATUS_FILTERS: ReadonlySet<string> = new Set([...Object.values(AgentStatus), "all"]);
const TOKEN_STATUS_FILTERS: ReadonlySet<string> = new Set([
  ...Object.values(IssuedTokenStatus),
  "all",
]);

/** A filter value as a `vault.read` row records it: verbatim when its vocabulary holds it, else by its presence. */
function closedFilter(value: string, vocabulary: ReadonlySet<string>): string | true {
  return vocabulary.has(value) ? value : true;
}

/** The filters a trail query applied, as its `vault.read` row records them: a closed vocabulary verbatim, any other filter by its presence. */
function auditQueryFilters(options: AuditQueryOptions | undefined): Record<string, unknown> {
  const filters: Record<string, unknown> = {};
  if (options?.eventType) filters.event_type = closedFilter(options.eventType, AUDIT_EVENT_TYPES);
  if (options?.excludeEventType) {
    filters.exclude_event_type = closedFilter(options.excludeEventType, AUDIT_EVENT_TYPES);
  }
  if (options?.principalType) {
    filters.principal_type = closedFilter(options.principalType, PRINCIPAL_TYPES);
  }
  if (options?.principalId) filters.principal_id = true;
  if (options?.secretId) filters.secret_id = true;
  if (isTimeFilter(options?.since)) filters.since = true;
  if (isTimeFilter(options?.until)) filters.until = true;
  if (options?.success !== undefined) filters.success = Boolean(options.success);
  if (options?.limit) filters.limit = Number(options.limit);
  return filters;
}

const TOKEN_ENDS: ReadonlySet<string> = new Set([ErrorCode.TOKEN_REVOKED, ErrorCode.TOKEN_EXPIRED]);
/** What `assertCallerHolds` refuses a caller with: a token's two ends, and the registry gate of one without. */
const CALLER_REFUSALS: ReadonlySet<string> = new Set([
  ...TOKEN_ENDS,
  ErrorCode.AGENT_NOT_FOUND,
  ErrorCode.AGENT_INACTIVE,
]);
const REGISTRY_REFUSALS: ReadonlySet<string> = new Set([
  ...CALLER_REFUSALS,
  ErrorCode.AGENT_EXISTS,
]);
const CREATE_REFUSALS: ReadonlySet<string> = new Set([
  ...CALLER_REFUSALS,
  ErrorCode.DUPLICATE_SECRET,
]);
const TOKEN_REFUSALS: ReadonlySet<string> = new Set([
  ErrorCode.AGENT_NOT_FOUND,
  ErrorCode.AGENT_INACTIVE,
]);
/** The detail of a refused re-mint's `token.create` row. */
function rotationDetail(
  subject: string,
  principalType: TokenPrincipalType,
): Record<string, unknown> {
  return { subject, principal_type: principalType, rotation: true };
}
const MINTED_JTI = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/**
 * Central orchestrator for the vault. Manages lifecycle, secrets, policies, audit, and JWT auth.
 */
export class VaultEngine {
  private state: VaultState = VaultState.SEALED;
  private store: SqliteStore | null = null;
  private kek: Uint8Array | null = null;
  private jwtKey: Uint8Array | null = null;
  private auditKey: Uint8Array | null = null;
  private vaultId: string | null = null;
  private sessionId: string | null = null;
  private unlockedBy: UnlockMethod | null = null;
  /**
   * Suspends the session-file identity check while this engine's own fresh
   * write is between the id assignment and the rename, so a slide started in
   * that window sustains the engine on the scheme check alone. Only
   * changePassword's write can meet one: an install writes while sealed, so no
   * slide starts, and the monitor's tick is a turn of the lifecycle queue.
   */
  private sessionWriteInFlight = false;

  private secretManager: SecretManager | null = null;
  private policyEngine: PolicyEngine | null = null;
  private agentRegistry: AgentRegistry | null = null;
  private auditLogger: AuditLogger | null = null;
  private auditQuery: AuditQuery | null = null;
  private httpInjector: HttpInjector | null = null;
  private processInjector: ProcessInjector | null = null;
  private mcpInjector: McpInjector | null = null;
  private mcpRegistry: McpConnectionRegistry | null = null;
  private databaseInjector: DatabaseInjector | null = null;
  private sshInjector: SshInjector | null = null;
  private gitInjector: GitInjector | null = null;
  private smtpInjector: SmtpRunner | null = null;
  private imapInjector: ImapRunner | null = null;
  private websocketExecutor: WebsocketExecutor = executeWebsocketAction;
  private sftpExecutor: SftpExecutor = executeSftpAction;
  private dockerExecutor: DockerExecutor = executeDockerRegistryAction;
  private sshBootstrap: SshBootstrapSeam = {
    refuseVaultHost: refuseWindowsVaultHost,
    refuseOldClient: refuseUnsupportedSshClient,
    refuseClassicalClient: refuseClientWithoutPqKex,
    refuseClientWithoutKeyType,
    run: runBootstrap,
  };
  private sftpRender: SftpRenderSeam = {
    refuseOldClient: (sshPath, envAllowlist) =>
      refuseUnsupportedSshClient(sshPath, envAllowlist, "render"),
    refuseClassicalClient: refuseClientWithoutPqKex,
    run: runRender,
  };
  private daemonPaths: DaemonPaths | undefined;
  private sessionManager: SessionManager;
  /** The file-mode monitor's timer. */
  private sessionMonitorInterval: ReturnType<typeof setInterval> | null = null;
  /**
   * The memory-mode tick's timer: started at an install that succeeds where none runs;
   * `stopSessionMonitor` leaves it, `destroy()` alone clears it.
   */
  private expiredEraseInterval: ReturnType<typeof setInterval> | null = null;
  /** The memory-mode tick's erase is running; a tick meanwhile does nothing. */
  private expiredEraseRunning = false;
  /** The texts told in the memory-mode tick's current run of failing erases: the run tells none again. */
  private readonly expiredEraseTold = new Set<string>();
  /** The session-file warnings of the memory-mode tick's running erase, held for its latch; null outside one. */
  private heldSessionWarnings: Error[] | null = null;
  /** The file-mode check's last read of the session file failed and was told: the next failure is not. */
  private sessionReadFailing = false;
  private lastSessionSlideAt = 0;
  private sessionSlide: Promise<void> | null = null;
  private lifecycle: Promise<void> = Promise.resolve();
  /**
   * The seals requested, one for each `lock()` and `destroy()` at its call; never reset. An
   * install takes it at its own call, before its turn is queued, so a count that has moved by
   * one of its tests means a seal was called after it, queued behind it: the install gives way.
   */
  private sealRequests = 0;
  /**
   * The engine's own copy of its session's expiry, set by its install and its own slides: every
   * authenticated operation enforces it synchronously, and the file-mode check seals once it has
   * passed with no use in flight, whatever the file another process slides says.
   */
  private sessionExpiresAt: number | null = null;
  private readonly sessionTtlMs: number;
  private readonly sessionMode: "file" | "memory";
  private readonly oauthRefreshInFlight = new Map<string, Promise<number | null>>();
  /** The egress proxy's open leases, each its own closer — drained by `wipeKeys`. */
  private readonly openProxyLeases = new OpenSet<(outcome: ProxyOutcome) => void>();
  /**
   * The public halves the agent sockets derived, by secret id, with the stored
   * value each came from (`version` and the ciphertext's IV) — null for a value
   * that is no loadable private key. Public material only; cleared by `wipeKeys`.
   */
  private readonly agentSocketBlobs = new Map<
    string,
    { version: number; ctIv: string; publicKeyBlob: Buffer | null }
  >();
  /**
   * The egress proxy's kept response headers, one record a secret and principal
   * (`keptRecordKey`), each with the stored value and the agent's registration
   * its requests were made with: written by a lease's close after its row,
   * judged against the store at every read (`keptResponseHeaders`). Memory
   * only; an agent's dropped by `deleteAgent`, all cleared by `wipeKeys`.
   */
  private readonly keptHeaderRecords = new Map<string, KeptHeaderRecord>();
  /** The bootstrap marks this engine's running calls hold: the claim by secret id. Cleared by `wipeKeys`. */
  private readonly bootstrapHolds = new Map<string, string>();
  /**
   * The agent sockets' per-secret signature buckets and per-consumer signature
   * and listing buckets (`sign:<consumer>`, `listing:<consumer>`), `use_secret`'s budget
   * (`RATE_LIMIT_USE_SECRET` a minute): the socket answers no token, so no
   * interface in front of the engine limits it as REST, MCP and the proxy do.
   */
  private readonly agentSocketLimiter = new RateLimiter();
  /**
   * The sftp render's slot buckets, `<principal type>:<principal id>:<slot id>`,
   * `RENDER_SLOT_LIMIT_PER_MINUTE` a minute: a slot is no handle an interface
   * in front of the engine limits.
   */
  private readonly renderSlotLimiter = new RateLimiter(
    RATE_LIMIT_GLOBAL,
    RATE_LIMIT_PER_SECRET,
    RENDER_SLOT_LIMIT_PER_MINUTE,
  );
  /** The renders this engine runs, one per `<host, ASCII lower-cased, trailing dots dropped>:<port>:<path>`: each call drops its own once its run has settled; a lock leaves them. */
  private readonly renderHolds = new Set<string>();
  /** The registered renders, each its own seal — drained by `wipeKeys` before a key goes. */
  private readonly openRenders = new OpenSet<() => void>();
  /** The uses past their registration, each removed by its own call — sealed by `wipeKeys` before a key goes. */
  private readonly openUses = new OpenSet<OpenUse>();
  /** The running bootstraps' spawns, each removed by its own call — aborted by `wipeKeys`. */
  private readonly openBootstraps = new OpenSet<AbortController>();

  constructor(private readonly options: VaultEngineOptions) {
    this.sessionManager = new SessionManager(options.sessionPath, {
      protector: options.sessionKeyProtector,
      onPermissionRepairFailure: (error) => this.tellSessionFileWarning(error),
    });
    setJobWrapperUnavailableHandler(options.onJobWrapperUnavailable ?? null);
    this.sessionTtlMs = Math.min(
      options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS,
      MAX_SESSION_TTL_MS,
    );
    this.sessionMode = options.sessionMode ?? "file";
  }

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  /**
   * Initialize a new vault: generate keys, write session, commit. One turn of the lifecycle
   * queue that installs its keys as `unlockFromSlot` does, sealed until it commits: after its
   * last give-way test, with no wait between, one transaction tests again that the database
   * holds no vault (`VAULT_ALREADY_EXISTS`) and writes the vault's meta, its wrapped keys and
   * the `vault.unlock` row; then the state turns to unlocked. Any failure from the install on
   * seals the engine, erases the session file by session id as `unlockFromSlot`'s failure path
   * erases it, and leaves no vault, the database file the turn opened holding none (a later
   * `initVault` there succeeds). A `lock()` or `destroy()` called after this call, before its
   * turn or during it, makes it give way, `VAULT_LOCKED`, with no row written: at the test
   * after the key derivation with the keys zeroed and nothing written, at the tests after the
   * slide's settle and the session write through that failure path.
   */
  async initVault(password: string): Promise<{ vaultId: string }> {
    this.validatePassword(password);
    const requests = this.sealRequests;

    return this.runLifecycle(async () => {
      let gaveWay = false;
      const giveWay = (): void => {
        if (this.sealRequests !== requests) {
          gaveWay = true;
          throw VaultError.vaultLocked();
        }
      };
      const ownStore = this.store === null;
      const store = this.store ?? new SqliteStore(this.options.dbPath);
      let keys: Awaited<ReturnType<typeof createVaultKeys>>;
      try {
        // Re-initializing rewraps the KEK; every existing secret's DEK would
        // become permanently undecryptable. Refuse instead of destroying data.
        if (store.getMeta("vault_id") !== undefined) {
          throw VaultError.vaultAlreadyExists();
        }
        keys = await createVaultKeys(password);
      } catch (err) {
        if (ownStore) store.close();
        throw err;
      }
      if (this.sealRequests !== requests) {
        wipeBuffer(keys.kek);
        wipeBuffer(keys.jwtKey);
        wipeBuffer(keys.auditKey);
        if (ownStore) store.close();
        throw VaultError.vaultLocked();
      }

      const sessionId = generateUUIDv7();
      const ended = this.sessionId;
      try {
        try {
          if (this.holdsSession()) {
            this.wipeKeys();
            this.stopSessionMonitor();
          }
          this.state = VaultState.SEALED;
          this.kek = keys.kek;
          this.jwtKey = keys.jwtKey;
          this.auditKey = keys.auditKey;
          this.store = store;
          this.vaultId = keys.vaultId;
          this.unlockedBy = "password";

          this.initManagers();
          await this.writeNewSession(sessionId, giveWay);
          giveWay();

          const logger = this.auditLogger as AuditLogger;
          store.transaction(() => {
            // Another engine on this file may have committed a vault during this turn's waits.
            if (store.getMeta("vault_id") !== undefined) {
              throw VaultError.vaultAlreadyExists();
            }
            store.setMeta("vault_id", keys.vaultId);
            store.setMeta("vault_version", VAULT_VERSION);

            // Store wrapped KEK
            store.setMeta("kdf_salt", Buffer.from(keys.salt).toString("base64"));
            store.setMeta("wrapped_kek", Buffer.from(keys.wrappedKek).toString("base64"));
            store.setMeta("wrapped_kek_iv", Buffer.from(keys.wrappedKekIv).toString("base64"));
            store.setMeta("wrapped_kek_tag", Buffer.from(keys.wrappedKekTag).toString("base64"));

            // Store wrapped JWT and audit keys in vault_meta
            this.storeWrappedKey(store, "wrapped_jwt_key", keys.wrappedJwtKey);
            this.storeWrappedKey(store, "wrapped_audit_key", keys.wrappedAuditKey);

            logger.log({
              eventType: AuditEventType.VAULT_UNLOCK,
              sessionId: this.sessionId ?? undefined,
            });
          });

          this.state = VaultState.UNLOCKED;
          // Enforce the session TTL for long-lived engines too (SDK direct mode),
          // not only loadSession-created ones.
          this.startSessionMonitor();
          return { vaultId: keys.vaultId };
        } catch (err) {
          this.sealExpired();
          await this.eraseSessionsById(gaveWay ? [sessionId] : [sessionId, ended]);
          throw err;
        }
      } catch (err) {
        if (err instanceof VaultError) throw err;
        throw VaultError.internalError(vaultText`the unlock failed unexpectedly`);
      }
    });
  }

  /**
   * The fail-closed version guard every entry path shares: a missing stamp,
   * one newer than this binary supports, or one below the v1.5 floor
   * (the 1.0–1.4 line cannot be upgraded) all refuse as VAULT_CORRUPTED.
   * Numeric per-component compare: a lexicographic string compare orders
   * "1.10.0" before "1.2.0" and defeats the guard.
   */
  private assertVaultVersionOpenable(store: SqliteStore, closeOnFailure: boolean): void {
    const vaultVersion = store.getMeta("vault_version");
    let message: string | null = null;
    if (!vaultVersion) {
      message = "vault_version row is missing";
    } else if (!isWellFormedVaultVersion(vaultVersion)) {
      message = "vault_version row is not a valid version stamp";
    } else if (!isVaultVersionSupported(vaultVersion, VAULT_VERSION)) {
      message = `Vault version ${vaultVersion} is newer than supported ${VAULT_VERSION}`;
    } else if (!meetsVaultVersionFloor(vaultVersion, VAULT_VERSION_FLOOR)) {
      message = `Vault version ${vaultVersion} predates the supported minimum ${VAULT_VERSION_FLOOR} and cannot be upgraded — move or delete the vault directory and run harpoc init`;
    }
    if (message !== null) {
      if (closeOnFailure) store.close();
      throw VaultError.vaultCorrupted(message);
    }
  }

  /**
   * Unlock an existing vault with a password.
   */
  async unlock(password: string): Promise<void> {
    await this.unlockFromSlot("password", async (store) => {
      const salt = this.loadBase64Meta(store, "kdf_salt");
      const wrappedKek = this.loadBase64Meta(store, "wrapped_kek");
      const wrappedKekIv = this.loadBase64Meta(store, "wrapped_kek_iv");
      const wrappedKekTag = this.loadBase64Meta(store, "wrapped_kek_tag");

      // Wrapped JWT/audit keys are mandatory — the key hierarchy has exactly
      // one instantiation (random keys wrapped with the KEK); a vault without
      // them is corrupted, never a candidate for a derivation fallback.
      const wrappedJwtKey = this.loadWrappedKey(store, "wrapped_jwt_key");
      const wrappedAuditKey = this.loadWrappedKey(store, "wrapped_audit_key");

      return unlockVault(
        password,
        salt,
        wrappedKek,
        wrappedKekIv,
        wrappedKekTag,
        wrappedJwtKey,
        wrappedAuditKey,
      );
    });
  }

  /**
   * Unlock through the unlock-key slot (deployment model B, M1) — the
   * daemon's headless path. The engine takes ownership of `key` and wipes it
   * whatever happens. A key that is not 32 bytes is refused before the vault
   * opens and counts against nothing; a vault without the slot is
   * UNLOCK_KEY_NOT_ENROLLED and counts nothing (no key was tried); a wrong key
   * is INVALID_UNLOCK_KEY and counts against the lockout the password shares.
   */
  async unlockWithKey(key: Uint8Array): Promise<void> {
    try {
      if (key.length !== AES_KEY_LENGTH) throw VaultError.invalidUnlockKey();
      await this.unlockFromSlot("credential", (store) => {
        if (store.getMeta("wrapped_kek_uk") === undefined) {
          throw VaultError.unlockKeyNotEnrolled();
        }
        const slot = this.loadWrappedKey(store, "wrapped_kek_uk");
        const wrappedJwtKey = this.loadWrappedKey(store, "wrapped_jwt_key");
        const wrappedAuditKey = this.loadWrappedKey(store, "wrapped_audit_key");
        return unlockVaultWithKey(
          key,
          slot.ciphertext,
          slot.iv,
          slot.tag,
          wrappedJwtKey,
          wrappedAuditKey,
        );
      });
    } finally {
      wipeBuffer(key);
    }
  }

  /**
   * The path both KEK slots share, one turn of the lifecycle queue: the store
   * opened or reused, the version guard, the one lockout counter and the slot's
   * own unwrap — a failure there leaves the engine as it was; then whatever the
   * engine holds wiped, the keys installed sealed, the session written, the counter
   * reset in one transaction with the `vault.unlock` row — `detail.method` on the key
   * path only, the password row as it always was — and the state turned to unlocked
   * last. A failure from the wipe on leaves the counter as it stood, seals the
   * engine, erases (file mode) the session file where it is the session's this
   * turn began or, unless the turn gave way, the one its wipe ended — another
   * session's is kept, an erase that fails is told to the warning seam — and leaves
   * as its `VaultError` or as `INTERNAL_ERROR`. A give-way so leaves the old
   * session's file to the seal behind it.
   * A `lock()` or `destroy()` called after this call, before its turn or during
   * it, makes it give way, `VAULT_LOCKED`: at the test after the unwrap — a
   * wrong key counted first, as ever — with the keys zeroed, nothing written and
   * the engine as the turn found it, so the seal behind writes its row under the
   * session the engine held; at the tests after the slide's settle and the
   * session write through the failure path above, the last test standing before
   * the row with no wait between.
   */
  private async unlockFromSlot(
    method: "password" | "credential",
    unwrapSlot: (store: SqliteStore) => Promise<UnlockedKeys> | UnlockedKeys,
  ): Promise<void> {
    const requests = this.sealRequests;
    await this.runLifecycle(async () => {
      let gaveWay = false;
      const giveWay = (): void => {
        if (this.sealRequests !== requests) {
          gaveWay = true;
          throw VaultError.vaultLocked();
        }
      };
      const ownStore = this.store === null;
      const opened = this.store ?? SqliteStore.openExisting(this.options.dbPath);
      if (opened === null) throw VaultError.vaultNotFound();

      const vaultId = opened.getMeta("vault_id");
      if (!vaultId) {
        if (ownStore) opened.close();
        throw VaultError.vaultNotFound();
      }

      this.assertVaultVersionOpenable(opened, ownStore);

      let keys: UnlockedKeys;
      try {
        // Lockout and meta reads live inside the try so any throw (lockout
        // active, corrupted meta) closes the store we opened in this call.
        this.checkLockout(opened);
        keys = await unwrapSlot(opened);
      } catch (err) {
        if (err instanceof VaultError && err.code === ErrorCode.ENCRYPTION_ERROR) {
          // Wrong password or unlock key — the shared lockout counter counts it
          // (persisted synchronously) on an open store: a synchronous seal during
          // the derivation has closed the engine's.
          const counter = opened.db.open ? opened : SqliteStore.openExisting(this.options.dbPath);
          if (counter === null) throw VaultError.vaultNotFound();
          try {
            this.incrementLockout(counter);
          } finally {
            if (counter !== this.store) counter.close();
          }
          throw method === "password"
            ? VaultError.invalidPassword()
            : VaultError.invalidUnlockKey();
        }
        if (ownStore) opened.close();
        throw err;
      }
      if (this.sealRequests !== requests) {
        wipeBuffer(keys.kek);
        wipeBuffer(keys.jwtKey);
        wipeBuffer(keys.auditKey);
        if (ownStore) opened.close();
        throw VaultError.vaultLocked();
      }

      const sessionId = generateUUIDv7();
      const ended = this.sessionId;
      try {
        try {
          // By what the engine holds, as a defence that does not rest on the state.
          if (this.holdsSession()) {
            this.wipeKeys();
            this.stopSessionMonitor();
          }
          this.state = VaultState.SEALED;
          this.kek = keys.kek;
          this.jwtKey = keys.jwtKey;
          this.auditKey = keys.auditKey;
          const store = opened.db.open ? opened : SqliteStore.openExisting(this.options.dbPath);
          if (store === null) throw VaultError.vaultNotFound();
          this.store = store;
          this.vaultId = vaultId;
          this.unlockedBy = method;

          this.initManagers();
          await this.writeNewSession(sessionId, giveWay);
          giveWay();

          const logger = this.auditLogger as AuditLogger;
          store.transaction(() => {
            store.setMeta("failed_attempts", "0");
            logger.log({
              eventType: AuditEventType.VAULT_UNLOCK,
              ...(method === "credential" ? { detail: { method } } : {}),
              sessionId: this.sessionId ?? undefined,
            });
          });

          this.state = VaultState.UNLOCKED;
          // Enforce the session TTL for long-lived engines too (SDK direct mode),
          // not only loadSession-created ones.
          this.startSessionMonitor();
        } catch (err) {
          this.sealExpired();
          await this.eraseSessionsById(gaveWay ? [sessionId] : [sessionId, ended]);
          throw err;
        }
      } catch (err) {
        if (err instanceof VaultError) throw err;
        throw VaultError.internalError(vaultText`the unlock failed unexpectedly`);
      }
    });
  }

  /**
   * Load session from file (for long-lived processes like MCP server). One turn of
   * the lifecycle queue: an unreadable or foreign session answers false and leaves
   * the engine as it was; a readable one is installed as `unlockFromSlot` installs
   * its keys, the state turned to unlocked last, and a failure from the install on
   * seals the engine. A `lock()` or `destroy()` called after this call, before its
   * turn or during it, makes a readable session give way, `VAULT_LOCKED` (an
   * unreadable or foreign one still answers false): at the test after the read with
   * the decrypted keys zeroed and the engine as the turn found it, at the test after
   * the slide's settle by sealing the engine. `loadSession()` erases no session file,
   * and where it answers false it starts no session check (no monitor, no tick): its
   * caller calls `eraseExpiredSession()` itself to erase an expired session file.
   */
  async loadSession(): Promise<boolean> {
    const requests = this.sealRequests;
    return this.runLifecycle(async () => {
      const session = await this.sessionManager.readSession();
      if (!session) return false;

      const ownStore = this.store === null;
      const store = this.store ?? SqliteStore.openExisting(this.options.dbPath);
      if (store === null) return false;
      const vaultId = store.getMeta("vault_id");
      if (!vaultId || vaultId !== session.vault_id) {
        if (ownStore) store.close();
        return false;
      }

      // The same fail-closed guard `unlock` enforces. Without it, every entry
      // path that reuses a session file — i.e. all of them except init/unlock —
      // let an older binary open and write a newer-format vault. Thrown
      // rather than reported as "no session": falling through would prompt for a
      // password and then raise this very error from `unlock`.
      this.assertVaultVersionOpenable(store, ownStore);

      // Unwrap KEK and JWT key from session
      const sessionKeyBytes = Buffer.from(session.session_key, "base64");
      let kek: Uint8Array | null = null;
      let jwtKey: Uint8Array | null = null;
      let keys: { kek: Uint8Array; jwtKey: Uint8Array; auditKey: Uint8Array };
      try {
        kek = decrypt(
          sessionKeyBytes,
          new Uint8Array(Buffer.from(session.wrapped_kek, "base64")),
          new Uint8Array(Buffer.from(session.wrapped_kek_iv, "base64")),
          new Uint8Array(Buffer.from(session.wrapped_kek_tag, "base64")),
          AAD_SESSION_KEK,
        );
        jwtKey = decrypt(
          sessionKeyBytes,
          new Uint8Array(Buffer.from(session.wrapped_jwt_key, "base64")),
          new Uint8Array(Buffer.from(session.wrapped_jwt_key_iv, "base64")),
          new Uint8Array(Buffer.from(session.wrapped_jwt_key_tag, "base64")),
          AAD_SESSION_JWT,
        );
        keys = {
          kek,
          jwtKey,
          auditKey: decrypt(
            sessionKeyBytes,
            new Uint8Array(Buffer.from(session.wrapped_audit_key, "base64")),
            new Uint8Array(Buffer.from(session.wrapped_audit_key_iv, "base64")),
            new Uint8Array(Buffer.from(session.wrapped_audit_key_tag, "base64")),
            AAD_SESSION_AUDIT,
          ),
        };
      } catch {
        if (kek !== null) wipeBuffer(kek);
        if (jwtKey !== null) wipeBuffer(jwtKey);
        if (ownStore) store.close();
        return false;
      } finally {
        wipeBuffer(sessionKeyBytes);
      }
      if (this.sealRequests !== requests) {
        wipeBuffer(keys.kek);
        wipeBuffer(keys.jwtKey);
        wipeBuffer(keys.auditKey);
        if (ownStore) store.close();
        throw VaultError.vaultLocked();
      }

      try {
        // By what the engine holds, as a defence that does not rest on the state.
        if (this.holdsSession()) {
          this.wipeKeys();
          this.stopSessionMonitor();
        }
        this.state = VaultState.SEALED;
        this.kek = keys.kek;
        this.jwtKey = keys.jwtKey;
        this.auditKey = keys.auditKey;
        this.store = store;
        this.vaultId = vaultId;
        this.unlockedBy = "session";

        // Sealed, so no slide starts any more: the old session's last one lands
        // before the new expiry is set, never after it.
        await this.settleSessionSlide();
        if (this.sealRequests !== requests) throw VaultError.vaultLocked();
        // Memory mode takes the keys and leaves the file to its owner: no session of its own.
        if (this.sessionMode === "file") {
          this.sessionId = session.session_id;
          this.sessionExpiresAt = session.expires_at;
        }

        this.initManagers();
        this.state = VaultState.UNLOCKED;
        this.startSessionMonitor();
        return true;
      } catch (err) {
        this.sealExpired();
        if (err instanceof VaultError) throw err;
        throw VaultError.internalError(vaultText`the unlock failed unexpectedly`);
      }
    });
  }

  /**
   * Lock the vault: sealed at the call and counted as a seal request, so an install
   * (`initVault`, `unlock`, `unlockWithKey`, `loadSession`) called before it gives way at its
   * next test, begun or not, `VAULT_LOCKED`, writing no row; then, in its turn of the lifecycle
   * queue, an engine that holds a session writes its `vault.lock` row, closes its downstream
   * MCP connections and wipes its keys; the session file is erased either way (file mode — a
   * memory-mode engine wrote none, and one in its directory is an administrator's). A failed
   * step leaves after the wipe, as its `VaultError` or as `INTERNAL_ERROR`. `caller` is
   * attribution only — the REST lock route's token (`POST /api/v1/vault/lock`, deployment
   * model B) stamps its principal and interface onto the `vault.lock` row; the trusted
   * local path passes none and keeps the NULL-principal row.
   */
  async lock(caller?: CallerContext): Promise<void> {
    this.state = VaultState.SEALED;
    this.sealRequests += 1;
    await this.runLifecycle(async () => {
      this.state = VaultState.SEALED;
      const held = this.holdsSession();
      try {
        try {
          if (held) {
            this.auditLogger?.log({
              eventType: AuditEventType.VAULT_LOCK,
              ...callerColumns(caller),
              ...(caller ? { detail: callerInterfaceDetail(caller) } : {}),
              sessionId: this.sessionId ?? undefined,
            });

            // Sealed first so no further use-driven slide can start, then settle any
            // in-flight slide — its atomic rename racing the secure erase below could
            // otherwise resurrect the session file after the unlink. An engine that
            // holds nothing leaves that order to the session mutex, under which a
            // slide reads, checks and renames: its write cannot land after the erase.
            await this.settleSessionSlide();

            // Graceful downstream MCP teardown while the audit logger is still alive;
            // wipeKeys() below hard-kills anything that survived the budget.
            await this.mcpRegistry?.closeAll("vault_lock");
          }
        } finally {
          if (held) this.wipeKeys();
          try {
            if (this.sessionMode === "file") await this.sessionManager.eraseSession();
          } finally {
            this.stopSessionMonitor();
          }
        }
      } catch (err) {
        if (err instanceof VaultError) throw err;
        throw VaultError.internalError(vaultText`the lock failed unexpectedly`);
      }
    });
  }

  /**
   * Destroy and close everything. Does NOT erase the database, nor the session file. Sealed
   * at the call and counted as a seal request, as `lock()` is, so an install called before it
   * gives way at its next test, begun or not, `VAULT_LOCKED`, leaving no session file of its
   * own; then, in its turn, the keys wiped and the store closed.
   */
  async destroy(): Promise<void> {
    this.state = VaultState.SEALED;
    this.sealRequests += 1;
    await this.runLifecycle(async () => {
      this.state = VaultState.SEALED;
      try {
        try {
          await this.settleSessionSlide();
          await this.mcpRegistry?.closeAll("engine_destroy");
        } finally {
          this.wipeKeys();
          this.stopSessionMonitor();
          if (this.expiredEraseInterval) {
            clearInterval(this.expiredEraseInterval);
            this.expiredEraseInterval = null;
          }
          this.store?.close();
          this.store = null;
        }
      } catch (err) {
        if (err instanceof VaultError) throw err;
        throw VaultError.internalError(vaultText`the shutdown failed unexpectedly`);
      }
    });
  }

  /**
   * Erase the session file at the session path where it has expired, in either session mode
   * (`eraseSessionIf({ expired: true })`): a file that is live, cannot be read or does not parse is
   * kept. Takes no key and is no turn of the lifecycle queue. Never throws: a failed erase is told
   * through `onSessionFilePermissionRepairFailure` and answers `"kept"`.
   */
  async eraseExpiredSession(): Promise<"erased" | "absent" | "kept"> {
    try {
      return await this.sessionManager.eraseSessionIf({ expired: true });
    } catch (err) {
      this.tellSessionFileWarning(expiredEraseWarning(err));
      return "kept";
    }
  }

  getState(): VaultState {
    return this.state;
  }

  /**
   * Declares that this engine serves a daemon: the judgement of a local path
   * adds these paths to the vault-directory floor and requires every directory
   * of the path to be held. A later call replaces the paths.
   */
  declareDaemon(paths: DaemonPaths): void {
    this.daemonPaths = {
      protectedDirs: [...paths.protectedDirs],
      protectedFiles: [...paths.protectedFiles],
    };
  }

  // ---------------------------------------------------------------------------
  // Secrets
  // ---------------------------------------------------------------------------

  /**
   * Create a secret. `caller` is asked whether it still holds and is attribution
   * besides — `create` is not grantable per secret (there is no secret to carry
   * the row yet), so token scope governs it; without the caller every REST/MCP
   * create wrote a NULL-principal row, which is the documented marker for the
   * *trusted local path*.
   */
  async createSecret(
    input: {
      name: string;
      type: SecretType;
      project?: string;
      value?: Uint8Array;
      expiresAt?: number;
    },
    caller?: CallerContext,
  ): Promise<CreateSecretResponse> {
    const s = this.assertUnlocked();
    try {
      this.assertCallerHolds(s, caller);
      // Audit row committed in the same transaction as the secret row:
      // a crash cannot yield a created-but-unaudited secret, and an unwritable
      // audit log rolls the create back.
      return await s.secretManager.createSecret(
        input,
        (result, secretId) => {
          s.auditLogger.log({
            eventType: AuditEventType.SECRET_CREATE,
            secretId,
            ...callerColumns(caller),
            detail: {
              handle: result.handle,
              status: result.status,
              ...callerInterfaceDetail(caller),
            },
            sessionId: this.sessionId ?? undefined,
          });
        },
        () => {
          this.assertCallerHolds(s, caller);
        },
      );
    } catch (err) {
      this.refuseAudited(s, AuditEventType.SECRET_CREATE, err, {}, caller, {
        codes: CREATE_REFUSALS,
      });
    }
  }

  async getSecretInfo(handle: string, caller?: CallerContext): Promise<SecretInfo> {
    const s = this.assertUnlocked();
    const resolved = await this.enforceCallerPolicy(
      s,
      handle,
      caller,
      "read",
      AuditEventType.SECRET_READ,
      { handle },
    );
    // The resolved id, reported by the manager's read hook: without it the
    // success rows left `audit_log.secret_id` NULL, so `audit --secret <id>`
    // omitted exactly the successful reads of that secret.
    //
    // On the catch arm it is still undefined in every reachable case — the
    // manager's getSecretInfo throws only out of handle resolution, which runs
    // before the hook fires (a throw after it would mean the name decrypt
    // failed, i.e. a corrupted vault). It is passed anyway so this arm stays
    // identical in shape to getSecretValue's, where the id genuinely is set by
    // the time the throw happens: the cert-value refusal and the usability check
    // both sit after the hook there (secret-manager.ts).
    let secretId: string | undefined;
    let info: SecretInfo;
    try {
      info = await s.secretManager.getSecretInfo(handle, (id) => (secretId = id), resolved);
    } catch (err) {
      this.auditDenied(s, AuditEventType.SECRET_READ, err, { handle }, secretId, caller);
      throw await this.concealHandleError(s, err, handle, caller);
    }

    s.auditLogger.log({
      eventType: AuditEventType.SECRET_READ,
      secretId,
      ...callerColumns(caller),
      detail: { handle, ...callerInterfaceDetail(caller) },
      sessionId: this.sessionId ?? undefined,
    });

    return info;
  }

  async getSecretValue(handle: string, caller?: CallerContext): Promise<Uint8Array> {
    const s = this.assertUnlocked();
    await this.enforceCallerPolicy(s, handle, caller, "read", AuditEventType.SECRET_READ, {
      handle,
      action: "get_value",
    });
    let secretId: string | undefined;
    let value: Uint8Array;
    try {
      value = await s.secretManager.getSecretValue(handle, (id) => (secretId = id));
    } catch (err) {
      this.auditDenied(
        s,
        AuditEventType.SECRET_READ,
        err,
        { handle, action: "get_value" },
        secretId,
        caller,
      );
      throw await this.concealHandleError(s, err, handle, caller);
    }

    try {
      this.assertCallKeys(s);
      // On the secret the value is of: the name can have come to another during the wait.
      this.judgeCaller(
        s,
        secretId as string,
        caller,
        "read",
        AuditEventType.SECRET_READ,
        { handle, action: "get_value" },
        handle,
      );
      s.auditLogger.log({
        eventType: AuditEventType.SECRET_READ,
        secretId,
        ...callerColumns(caller),
        detail: { handle, action: "get_value", ...callerInterfaceDetail(caller) },
        sessionId: this.sessionId ?? undefined,
      });
    } catch (err) {
      wipeBuffer(value);
      throw err;
    }

    return value;
  }

  /**
   * List secrets (metadata only). A token-derived caller sees only what its
   * principals may enumerate (thesis §4.7 `list`): a secret is listed only
   * when a grant to one of the caller's principals carries `list` or `admin`
   * (a secret with no rows is listed to no token caller), so a
   * read-gated secret's metadata row cannot be recovered from the listing.
   * Filtering is silent per secret; the listing's one `vault.read` row counts
   * what it withheld. An absent caller is the trusted local path (CLI,
   * in-process SDK) and sees everything; so does an
   * admin-scoped user-type token since v1.4.1, the one caller class the
   * per-secret gate exempts — a gated secret must not vanish from the
   * operator's own listing while they may still address it.
   */
  listSecrets(project?: string, caller?: CallerContext): SecretInfo[] {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "list_secrets" });
    const { entries, listable } = this.listableEntries(s, project, caller);
    const listed = listable.map((entry) => entry.info);

    this.auditVaultRead(s, caller, {
      operation: "list_secrets",
      ...(project !== undefined ? { project: entries.length > 0 ? project : true } : {}),
      count: listed.length,
      withheld: entries.length - listed.length,
    });
    return listed;
  }

  async setSecretValue(handle: string, value: Uint8Array, caller?: CallerContext): Promise<void> {
    const s = this.assertUnlocked();
    await this.enforceCallerPolicy(s, handle, caller, "rotate", AuditEventType.SECRET_CREATE, {
      handle,
      action: "set_value",
    });
    let resolvedId: string | undefined;
    try {
      await s.secretManager.setSecretValue(
        handle,
        value,
        (secretId) => {
          this.assertCallerHolds(s, caller);
          s.auditLogger.log({
            eventType: AuditEventType.SECRET_CREATE,
            secretId,
            ...callerColumns(caller),
            detail: { handle, action: "set_value", ...callerInterfaceDetail(caller) },
            sessionId: this.sessionId ?? undefined,
          });
        },
        (id) => (resolvedId = id),
      );
    } catch (err) {
      this.auditDenied(
        s,
        AuditEventType.SECRET_CREATE,
        err,
        { handle, action: "set_value" },
        resolvedId,
        caller,
      );
      throw await this.concealHandleError(s, err, handle, caller);
    }
  }

  async rotateSecret(handle: string, newValue: Uint8Array, caller?: CallerContext): Promise<void> {
    const s = this.assertUnlocked();
    const resolved = await this.enforceCallerPolicy(
      s,
      handle,
      caller,
      "rotate",
      AuditEventType.SECRET_ROTATE,
      { handle },
    );
    let resolvedId: string | undefined;
    try {
      await s.secretManager.rotateSecret(
        handle,
        newValue,
        (secretId) => {
          this.assertCallerHolds(s, caller);
          s.auditLogger.log({
            eventType: AuditEventType.SECRET_ROTATE,
            secretId,
            ...callerColumns(caller),
            detail: { handle, ...callerInterfaceDetail(caller) },
            sessionId: this.sessionId ?? undefined,
          });
        },
        (id) => (resolvedId = id),
        resolved,
      );
    } catch (err) {
      this.auditDenied(s, AuditEventType.SECRET_ROTATE, err, { handle }, resolvedId, caller);
      throw await this.concealHandleError(s, err, handle, caller);
    }

    // The kept connection alone, never `terminate`: that waits for a pending connect, and one
    // begun under the older value ends itself where it publishes.
    const kept = s.mcpRegistry.get(resolvedId as string);
    if (kept !== undefined) {
      await s.mcpRegistry.endEntry(
        kept,
        "credential_rotated",
        attributionFromCaller(caller, this.sessionId),
      );
    }
  }

  /**
   * Whether an active secret of this name exists in the project — the
   * duplicate check `createSecret` makes, without the create, recorded as one
   * `vault.read` row that holds `found` and no name: the modern MCP leg asks
   * before it opens a value form.
   */
  async secretNameTaken(name: string, project?: string, caller?: CallerContext): Promise<boolean> {
    const s = this.assertUnlocked();
    let found: boolean;
    try {
      found = await s.secretManager.hasActiveSecret(name, project);
    } finally {
      this.assertCallKeys(s);
    }
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "name_taken" });
    this.auditVaultRead(s, caller, {
      operation: "name_taken",
      ...(project !== undefined ? { project: found ? project : true } : {}),
      found,
    });
    return found;
  }

  /** The MCP pre-check's refusal of a name `secretNameTaken` found taken: `createSecret`'s `DUPLICATE_SECRET`, with its failed `secret.create` row. */
  async refuseTakenSecretName(name: string, caller?: CallerContext): Promise<never> {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.SECRET_CREATE, {});
    this.refuseAudited(
      s,
      AuditEventType.SECRET_CREATE,
      VaultError.duplicateSecret(name),
      {},
      caller,
    );
  }

  /**
   * The rotate pre-flight: resolves the handle and enforces the caller's
   * `rotate` grant exactly as `rotateSecret` will — a failure is audited as a
   * denied `secret.rotate` and concealed per the existence rule — so a refusal
   * lands before any value is collected (both eras). With no caller the trusted
   * local path resolves the handle alone.
   */
  async assertRotateAllowed(handle: string, caller?: CallerContext): Promise<void> {
    const s = this.assertUnlocked();
    const resolved = await this.enforceCallerPolicy(
      s,
      handle,
      caller,
      "rotate",
      AuditEventType.SECRET_ROTATE,
      { handle },
    );
    if (resolved === undefined) {
      await this.resolveSecretId(handle, caller, AuditEventType.SECRET_ROTATE);
    }
  }

  async revokeSecret(handle: string, caller?: CallerContext): Promise<RevokeSecretResult> {
    return (await this.revokeWithClassicalCa(handle, caller)) ? { classicalRevoked: true } : {};
  }

  /**
   * `revokeSecret`; whether the secret was the primary CA and took a classical one with it.
   * `primaryOnly` is `createProxyCa`'s: another secret can have taken the CA's name since the
   * creation judged its holder, and is refused here as it is there.
   */
  private async revokeWithClassicalCa(
    handle: string,
    caller?: CallerContext,
    primaryOnly = false,
  ): Promise<boolean> {
    const s = this.assertUnlocked();
    const resolved = await this.enforceCallerPolicy(
      s,
      handle,
      caller,
      "revoke",
      AuditEventType.SECRET_REVOKE,
      { handle },
    );
    let resolvedId: string | undefined;
    let revokedId: string | undefined;
    let classicalRevoked = false;
    try {
      const secret = resolved ?? (await s.secretManager.resolveHandle(handle));
      resolvedId = secret.id;
      await s.secretManager.revokeSecret(
        handle,
        (secretId) => {
          this.assertCallerHolds(s, caller);
          revokedId = secretId;
          if (isPrimaryCa(s.store, secretId)) {
            classicalRevoked = this.revokeClassicalCa(s, caller, { reason: "primary_revoked" });
          } else if (primaryOnly) {
            throw new VaultError(ErrorCode.DUPLICATE_SECRET, PRIMARY_CA.nameHeld);
          }
          this.auditRevocation(
            s,
            secretId,
            handle,
            caller,
            classicalRevoked ? { classical_revoked: true } : undefined,
          );
          s.store.clearBootstrapMark(secretId);
        },
        secret,
      );
    } catch (err) {
      this.auditDenied(s, AuditEventType.SECRET_REVOKE, err, { handle }, resolvedId, caller);
      throw await this.concealHandleError(s, err, handle, caller);
    }

    // A use that has read the value and a downstream MCP child spawned with it
    // outlive the revocation otherwise — the child keeps running with the revoked
    // plaintext in its environment until lock/destroy/TTL-seal, and use-driven
    // slides push that out indefinitely. Ended after the revoke commits, so a
    // failed ending cannot roll the revocation back.
    if (revokedId) {
      await this.endRevokedSecret(s, revokedId, attributionFromCaller(caller, this.sessionId));
    }
    return classicalRevoked;
  }

  private auditRevocation(
    s: UnlockedState,
    secretId: string,
    handle: string,
    caller: CallerContext | undefined,
    extra?: Record<string, unknown>,
  ): void {
    s.auditLogger.log({
      eventType: AuditEventType.SECRET_REVOKE,
      secretId,
      ...callerColumns(caller),
      detail: { handle, ...extra, ...callerInterfaceDetail(caller) },
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * Revoke the stored classical CA where one is live, with its row; whether one was. Read inside
   * the transaction, so one that another process has just revoked gets no second row.
   */
  private revokeClassicalCa(
    s: UnlockedState,
    caller?: CallerContext,
    extra?: Record<string, unknown>,
  ): boolean {
    return s.store.transaction(() => {
      const classical = classicalCaSecret(s.store);
      if (classical === undefined) return false;
      s.secretManager.revokeResolved(classical, (id) => {
        this.auditRevocation(s, id, PROXY_CA_CLASSICAL_HANDLE, caller, extra);
      });
      return true;
    });
  }

  /**
   * What an ending of a secret ends, behind its commit: each registered use of it, `SECRET_REVOKED`
   * with the row its own read of a revoked secret would leave, then the secret's MCP connection,
   * under `attribution`. The end of a classical CA with its primary does not come here: no use of a
   * vault-managed certificate is ever registered.
   */
  private async endRevokedSecret(
    s: UnlockedState,
    secretId: string,
    attribution: AuditAttribution | undefined,
  ): Promise<void> {
    for (const use of [...this.openUses]) {
      if (use.secretId !== secretId) continue;
      const { handle, detail } = use;
      try {
        this.endUse(use, VaultError.secretRevoked(echoHandle(handle)), { handle, ...detail });
      } catch {
        // The revoke stands, and the next use and the connection are still to be ended.
      }
    }
    await s.mcpRegistry.terminate(secretId, "secret_revoked", attribution);
  }

  /** The child's end after a refusal whose row is written: a raw failure of it adds no second row. */
  private async terminateAfterRow(
    s: UnlockedState,
    secretId: string,
    reason: string,
    attribution: AuditAttribution | undefined,
    end: "terminate" | "terminateStdio" = "terminate",
  ): Promise<void> {
    try {
      await s.mcpRegistry[end](secretId, reason, attribution);
    } catch (err) {
      throw toUseError(err);
    }
  }

  /**
   * Use a secret via a context-specific action (use_secret). Dispatches to the
   * request-mediated (HTTP), process-mediated (process) or MCP proxy injector.
   * The secret plaintext is resolved inside the vault, injected, and wiped
   * before return; it never crosses the vault-to-agent boundary.
   *
   * An `mcp` use that turns out the older side of a write where it takes its
   * seat is judged again from the start, once, on the same copy of the action.
   */
  async useSecret(
    handle: string,
    action: UseSecretAction,
    caller?: CallerContext,
  ): Promise<UseSecretResponse> {
    const call: UseCall = {};
    try {
      const s = this.assertUnlocked();
      const copy = snapshotAction(action) as UseSecretAction;
      const shapeRefusal = actionShapeRefusal(copy);
      if (shapeRefusal !== undefined) throw VaultError.invalidInput(shapeRefusal);
      try {
        return await this.useSecretInner(s, handle, copy, caller, call, false);
      } catch (err) {
        if (!(err instanceof OlderStateSignal)) throw err;
      }
      return await this.useSecretInner(s, handle, copy, caller, call, true);
    } finally {
      if (call.use !== undefined) this.openUses.delete(call.use);
      // Completion slide (throttled): a long-running action ends with a fresh
      // idle window instead of one aged by the action's own runtime.
      this.touchSession();
    }
  }

  /**
   * One judgement of a use and, where it passes, its run. An `mcp` use that is the older side
   * leaves the first by `OlderStateSignal`, without a row; in the last it is refused.
   */
  private async useSecretInner(
    s: UnlockedState,
    handle: string,
    action: UseSecretAction,
    caller: CallerContext | undefined,
    call: UseCall,
    last: boolean,
  ): Promise<UseSecretResponse> {
    const { type } = action;
    const faultRow = { handle, context: type };
    const bootstrap: SshBootstrapAction | undefined =
      type === "ssh" && action.operation === "bootstrap" ? action : undefined;
    const render: RenderRequest | undefined =
      bootstrap === undefined && type === "sftp" && action.operation === "render"
        ? { entry: action.entry, timeoutMs: action.timeout_ms }
        : undefined;

    let secret: Secret | undefined;
    // A row of a second judgement is the use's one row, from its first refusal on.
    const mark: AuditAttribution | undefined = call.use && { use: call.use };
    let attribution = mark;
    let policy: InjectionPolicy;
    let imapConnection: ConnectionConfig | undefined;
    let plan: BootstrapPlan | undefined;
    let use: OpenUse | undefined;
    let value: Uint8Array;
    const read: StateRows = {};
    try {
      try {
        secret = await s.secretManager.resolveHandle(handle);
      } catch (err) {
        this.assertCallKeys(s);
        this.refuseEndedCaller(
          s,
          caller,
          AuditEventType.SECRET_USE,
          faultRow,
          undefined,
          attribution,
        );
        this.auditDenied(
          s,
          AuditEventType.SECRET_USE,
          err,
          { handle, context: action.type },
          undefined,
          caller,
          attribution,
        );
        const concealed = await this.concealHandleError(s, err, handle, caller, toUseError);
        this.assertCallKeys(s);
        throw concealed;
      }
      this.assertCallKeys(s);
      assertNotEnded(call.use);
      // Ahead of the `try` below, whose `catch` ends the secret's child: another caller may share it.
      this.refuseEndedCaller(
        s,
        caller,
        AuditEventType.SECRET_USE,
        faultRow,
        secret.id,
        attribution,
      );

      // Per-secret policy enforcement (thesis §4.7) — before the injection
      // policy is read, any OAuth refresh runs, or the value is decrypted. A
      // refusal also ends this secret's live downstream child: the grant
      // it was spawned under no longer covers the caller, so the credential in
      // its environment must not outlive the refusal.
      try {
        this.checkResolvedCallerPolicy(
          s,
          secret.id,
          caller,
          "use",
          AuditEventType.SECRET_USE,
          { handle, context: action.type },
          handle,
          attribution,
        );
      } catch (err) {
        const by = attributionFromCaller(caller, this.sessionId);
        if (isRecordedRefusal(err)) {
          await this.terminateAfterRow(s, secret.id, "use_denied", by);
        } else {
          await s.mcpRegistry.terminate(secret.id, "use_denied", by);
        }
        throw err;
      }

      // Attribution for the injector-written audit rows ("by whom" / "through
      // which interface", thesis §4.2.4) — per invocation, never injector state.
      attribution = attributionFromCaller(caller, this.sessionId);
      if (mark !== undefined) attribution = { ...attribution, ...mark };

      policy = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
        this.loadInjectionPolicy(s, (secret as Secret).id, undefined, read),
      );
      attribution = attributionUnderPolicy(attribution, policy);

      // Status before the architectural guards below: an expired, revoked
      // or pending secret reports its own status — and the lazy EXPIRED
      // transition runs — instead of the INVALID_INPUT a guard would raise
      // first. Same failure semantics as the value block: the denial row, then
      // the registry backstop. The vault-managed-certificate refusal keeps its
      // place ahead of the status ladder — as it has on both value paths — because
      // the renewal census keys on the persisted status, so letting the lazy
      // transition run here would drop the expired certificate out of the very
      // set `server start --cert-renew` retries.
      try {
        if (isVaultManagedCertificate(s.store, secret)) {
          throw VaultError.certValueUnsupported(handle);
        }

        s.secretManager.assertUsable(secret, handle, {
          pending:
            secret.type === SecretType.OAUTH_TOKEN
              ? () => VaultError.oauthNotConfigured("OAuth flow not completed")
              : undefined,
        });
      } catch (err) {
        this.auditDenied(
          s,
          AuditEventType.SECRET_USE,
          err,
          { handle, context: action.type },
          secret.id,
          caller,
          attribution,
        );
        await this.terminateAfterRow(s, secret.id, "secret_unusable", attribution);
        throw toUseError(err);
      }

      if (render === undefined) {
        try {
          this.refuseRenderOnly(
            s,
            secret.id,
            policy,
            { handle, context: action.type },
            attribution,
          );
        } catch (err) {
          if (isRecordedRefusal(err)) {
            await this.terminateAfterRow(s, secret.id, "render_enabled", attribution);
          } else {
            await s.mcpRegistry.terminate(secret.id, "render_enabled", attribution);
          }
          throw err;
        }
      }

      if (bootstrap === undefined) {
        try {
          this.refuseBootstrapOnly(
            s,
            secret.id,
            policy,
            { handle, context: action.type },
            attribution,
          );
        } catch (err) {
          if (isRecordedRefusal(err)) {
            await this.terminateAfterRow(s, secret.id, "ssh_bootstrap_enabled", attribution);
          } else {
            await s.mcpRegistry.terminate(secret.id, "ssh_bootstrap_enabled", attribution);
          }
          throw err;
        }
        const refusal = await this.refuseOnBootstrapMark(
          s,
          secret,
          handle,
          { handle, context: action.type },
          caller,
          attribution,
        );
        this.assertCallKeys(s);
        if (refusal !== undefined) throw refusal;
      } else {
        plan = await this.judgeBootstrapAction(
          s,
          handle,
          bootstrap,
          secret,
          policy,
          caller,
          attribution,
        );
        this.assertCallKeys(s);
      }

      // Docker × isolation — fail closed BEFORE the dispatch arm,
      // before any spawn, and before the credential is even decrypted. The
      // spawned `docker` CLI is a thin client: the daemon the vault never
      // spawned performs the registry egress and writes the layers, and its Unix
      // socket survives `unshare -rn`, so wrapping the CLI would isolate the
      // messenger, not the actor. Documenting-and-allowing would make the audit
      // row assert an isolation that was never enforced. Same fail-closed answer
      // an isolation-incapable host gives, and network keeps precedence on the
      // terminate reason there too — though the composer answers with the
      // filesystem code when both flags are demanded; here the network code
      // keeps precedence, matching that terminate reason.
      this.assertDockerIsolationAllowed(s, action, policy, secret.id, caller, attribution);

      // SMTP STARTTLS × the mail TLS opt-out — the same pre-dispatch,
      // pre-credential placement: the opt-out cannot be honored on this leg, so
      // producing the credential for it is pure exposure.
      this.assertSmtpUsageAllowed(s, handle, action, secret, attribution);

      // IMAP × (mail TLS opt-out | OAuth secret) — the same pre-dispatch,
      // pre-credential placement, for the same reason: both are architectural
      // refusals that no credential can satisfy, so producing the credential
      // first is pure exposure. An OAuth-typed secret would otherwise run a live
      // token refresh (a refresh_token POST plus a persisted rotation) for a use
      // that is refused a few lines later, and a `tls: false` secret would be
      // decrypted for it. The loaded connection config is handed back so the
      // imap arm reads it once; every other action type returns without touching
      // the config store.
      imapConnection = this.assertImapUsageAllowed(s, handle, action, secret, attribution);

      // Not asked of a bootstrap or a render, which connect by ssh alone.
      if (policy.pq_key_exchange && plan === undefined && render === undefined) {
        const { id } = secret;
        const judged = PQ_JUDGED_CONFIG[action.type];
        const stored = this.auditedLoad(s, id, faultRow, attribution, () => ({
          mcp: judged === "mcp" ? this.loadMcpServerConfig(s, id) : undefined,
          connection:
            judged === "connection"
              ? (imapConnection ?? this.loadConnectionConfig(s, id))
              : undefined,
        }));
        await this.assertPqKeyExchangeAllowed(s, action, stored, id, faultRow, attribution);
        this.assertCallKeys(s);
      }

      if (plan === undefined) {
        const judged: UseSecretAction =
          render === undefined
            ? action
            : {
                type: "sftp",
                operation: "render",
                entry: render.entry as string,
                timeout_ms: render.timeoutMs as number | undefined,
              };
        this.assertTimeoutAllowed(s, handle, judged, secret.id, attribution);
      }

      if (render !== undefined) {
        return await this.runSftpRender(s, handle, render, secret, policy, caller, {
          current: () => attribution,
          underPolicy: (read) => {
            attribution = attributionUnderPolicy(attribution, read);
          },
        });
      }

      if (plan === undefined) {
        assertNotEnded(call.use);
        use = this.openUse(s, secret.id, handle, { handle, context: type }, attribution);
        if (call.use !== undefined) this.openUses.delete(call.use);
        call.use = use;
        attribution = use.attribution;
      }
      try {
        if (plan === undefined && secret.type === SecretType.OAUTH_TOKEN) {
          const accessToken = await this.getOAuthAccessToken(secret.id, handle, caller, s, read);
          value = new TextEncoder().encode(accessToken);
        } else {
          value = await this.decryptJudged(s, handle, secret.id, read);
        }
      } catch (err) {
        if (plan !== undefined && !this.holdsCallKeys(s)) throw VaultError.vaultLocked();
        this.auditDenied(
          s,
          AuditEventType.SECRET_USE,
          err,
          plan !== undefined ? plan.detail : { handle, context: action.type },
          secret.id,
          caller,
          attribution,
        );
        // Backstop for the out-of-process case: a CLI `secret revoke`, or a
        // lazy expiry detected in another process, cannot reach this process's
        // registry. The credential is no longer usable here, so any downstream
        // child still holding it is torn down before the refusal returns.
        await this.terminateAfterRow(s, secret.id, "secret_unusable", attribution);
        throw toUseError(err);
      }
      const ended = use && (s.auditLogger.sealed ? VaultError.vaultLocked() : use.ending);
      if (ended !== undefined) {
        wipeBuffer(value);
        throw ended;
      }
      // A bootstrap whose keys are gone is not asked: `runSshBootstrap` answers the seal, in this turn.
      if (plan === undefined || this.holdsCallKeys(s)) {
        const refused = this.judgeAgain(
          s,
          secret.id,
          caller,
          plan?.detail ?? { handle, context: action.type },
          handle,
          attribution,
        );
        if (refused !== undefined) {
          wipeBuffer(value);
          throw await refused;
        }
      }
    } catch (err) {
      if (!isRecordedRefusal(err)) {
        try {
          this.auditDenied(
            s,
            AuditEventType.SECRET_USE,
            err,
            { handle, context: action.type },
            secret?.id,
            caller,
            attribution,
          );
        } catch (auditErr) {
          throw auditErr instanceof VaultError
            ? auditErr
            : VaultError.internalError("the audit write failed unexpectedly");
        }
      }
      throw toUseError(err);
    }

    try {
      if (plan !== undefined) {
        return await this.runSshBootstrap(
          s,
          handle,
          plan,
          secret,
          policy,
          value,
          caller,
          attribution,
        );
      }
      // Exhaustive dispatch over the action union (thesis §5.3.1): every
      // context has an explicit arm and the default funnels into the
      // never-typed assertNever — a seventh action type without an arm is a
      // compile error, not a runtime fall-through.
      switch (action.type) {
        case "process":
          return await s.processInjector.executeWithSecret(
            action,
            value,
            policy,
            secret.id,
            attribution,
            use?.abort.signal,
          );

        case "mcp": {
          const { id } = secret;
          const config = this.auditedLoad(s, id, faultRow, attribution, () =>
            this.loadMcpServerConfig(s, id, value, read),
          );
          // Judged again, as in every arm that loads what the guard judged: a write can land during
          // the decrypt.
          if (policy.pq_key_exchange) {
            const stored = { mcp: config };
            const refused = this.assertPqKeyExchangeAllowed(
              s,
              action,
              stored,
              secret.id,
              faultRow,
              attribution,
            );
            if (refused !== undefined) await refused;
          }
          if (!config) {
            await s.mcpRegistry.terminate(secret.id, "config_removed", attribution);
            this.auditUse(
              s,
              secret.id,
              { handle, context: "mcp", error: ErrorCode.MCP_SERVER_NOT_CONFIGURED },
              false,
              attribution,
            );
            throw VaultError.mcpServerNotConfigured(echoHandle(handle));
          }
          try {
            return await s.mcpInjector.executeWithSecret(
              action,
              value,
              policy,
              config,
              id,
              attribution,
              use?.abort.signal,
              () => this.storeHolds(s, id, read),
            );
          } catch (err) {
            if (!last || !(err instanceof OlderStateSignal)) throw err;
            const refusal = VaultError.mcpConnectFailed(
              outside(config.server_name, [textOf(value)]),
              vaultText`superseded while connecting`,
            );
            this.auditUse(s, id, { ...faultRow, error: refusal.code }, false, attribution);
            throw refusal;
          }
        }

        case "http": {
          // Request-mediated (HTTP): enforce the per-secret URL allowlist before injection.
          if (!matchesUrlAllowlist(action.url, policy.url_allowlist)) {
            this.auditUse(
              s,
              secret.id,
              { context: "http", url: action.url, error: ErrorCode.URL_NOT_ALLOWED },
              false,
              attribution,
            );
            throw VaultError.urlNotAllowed(echoField(action, "url"));
          }

          // Tighten-only response-mode override (thesis §4.5.2): a loosening
          // override would reopen the echo channel — rejected before the
          // request executes.
          const policyMode = policy.response_mode;
          if (action.response_mode && !isResponseModeAllowed(policyMode, action.response_mode)) {
            this.auditUse(
              s,
              secret.id,
              {
                context: "http",
                url: action.url,
                requested_mode: action.response_mode,
                policy_mode: policyMode,
                error: ErrorCode.RESPONSE_MODE_NOT_ALLOWED,
              },
              false,
              attribution,
            );
            throw VaultError.responseModeNotAllowed(
              echoField(action, "response_mode"),
              token(policyMode, Object.values(ResponseMode)),
            );
          }
          const responseMode = action.response_mode ?? policyMode;

          const config = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
            this.loadConnectionConfig(s, secret.id, value),
          );
          const response = await s.httpInjector.executeWithSecret(
            {
              method: action.method,
              url: action.url,
              headers: action.headers,
              body: action.body,
              timeoutMs: action.timeout_ms,
              responseMode,
              responseHeaderAllowlist: policy.response_header_allowlist,
              urlAllowlist: policy.url_allowlist,
              caPem: config?.http?.ca_pem,
              pqKeyExchange: policy.pq_key_exchange,
            },
            value,
            action.injection,
            action.follow_redirects,
            secret.id,
            attribution,
            use?.abort.signal,
          );

          return response;
        }

        case "database": {
          const config = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
            this.loadConnectionConfig(s, secret.id, value),
          );
          if (policy.pq_key_exchange) {
            const stored = { connection: config };
            const refused = this.assertPqKeyExchangeAllowed(
              s,
              action,
              stored,
              secret.id,
              faultRow,
              attribution,
            );
            if (refused !== undefined) await refused;
          }
          return await s.databaseInjector.executeWithSecret(
            action,
            value,
            policy,
            config,
            secret.id,
            attribution,
            use?.abort.signal,
          );
        }

        case "ssh": {
          const config = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
            this.loadConnectionConfig(s, secret.id, value),
          );
          return await s.sshInjector.executeWithSecret(
            action as SshAction,
            value,
            policy,
            config,
            secret.id,
            attribution,
            use?.abort.signal,
          );
        }

        case "git": {
          const config = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
            this.loadConnectionConfig(s, secret.id, value),
          );
          return await s.gitInjector.executeWithSecret(
            action,
            value,
            policy,
            config,
            secret.id,
            attribution,
            {
              vaultFiles: [this.options.dbPath, this.options.sessionPath],
              ...(this.daemonPaths !== undefined ? { daemon: this.daemonPaths } : {}),
            },
            use?.abort.signal,
          );
        }

        case "smtp": {
          const connection = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
            this.loadConnectionConfig(s, secret.id, value),
          );
          if (policy.pq_key_exchange) {
            const stored = { connection };
            const refused = this.assertPqKeyExchangeAllowed(
              s,
              action,
              stored,
              secret.id,
              faultRow,
              attribution,
            );
            if (refused !== undefined) await refused;
          }
          const mail = connection?.mail;
          // `tls: false` is the audited plaintext opt-out on the implicit-TLS
          // leg — the one mail case the vault honors, mirroring the database
          // `tls_mode: "disable"` opt-out (which is audited on the config-set
          // row; the use row records it per invocation as well). Stamped only
          // when that leg was actually skipped: the STARTTLS leg cannot honor
          // the opt-out, and `assertSmtpUsageAllowed` has already refused that
          // combination above.
          const tlsOptOut = smtpSecurityOf(action) === "tls" && mail?.tls === false;
          const secretValue = textOf(value);
          const oauth: SmtpOAuth | undefined =
            secret.type === SecretType.OAUTH_TOKEN
              ? // XOAUTH2 authenticates the envelope sender's mailbox; the
                // OAuth row stores no account identity of its own.
                { accessToken: secretValue, username: action.from }
              : undefined;

          const witness = new TlsWitness();
          let execution: SmtpExecution;
          try {
            execution = await s.smtpInjector.run(
              action,
              secretValue,
              policy,
              mail,
              oauth,
              use?.abort.signal,
              witness,
            );
          } catch (err) {
            const mapped = mapSmtpThrow(err);
            this.auditUse(
              s,
              secret.id,
              {
                context: "smtp",
                ...buildSmtpAuditDetails(action, attemptedAttachments(action)),
                ...witness.facts(),
                ...(tlsOptOut ? { tls_opt_out: true } : {}),
                error: mapped.code,
              },
              false,
              attribution,
            );
            throw mapped;
          }

          this.auditUse(
            s,
            secret.id,
            {
              context: "smtp",
              ...execution.auditDetails,
              ...witness.facts(),
              ...(tlsOptOut ? { tls_opt_out: true } : {}),
            },
            true,
            attribution,
          );
          return execution.result;
        }

        case "imap": {
          // Loaded once by `assertImapUsageAllowed` above, which needed it for
          // the TLS refusal — re-reading it here would decrypt the same row a
          // second time.
          const mail = imapConnection?.mail;

          // A failed row's details describe the attempt with the
          // result-derived counter at zero: `uid_count` is "what was touched",
          // and a refusal touched nothing.
          const failedDetail = {
            context: "imap",
            ...buildImapAuditDetails(action, { affected: 0 }),
          };

          const imapSecretValue = textOf(value);
          const imapOAuth: ImapOAuth | undefined =
            secret.type === SecretType.OAUTH_TOKEN
              ? // `assertImapUsageAllowed` guarantees `account` is present on
                // this arm; XOAUTH2 authenticates that mailbox, mirroring how
                // the SMTP arm reads the identity off the envelope sender.
                { accessToken: imapSecretValue, username: action.account as string }
              : undefined;

          const witness = new TlsWitness();
          let execution: ImapExecution;
          try {
            execution = await s.imapInjector.run(
              action,
              imapSecretValue,
              policy,
              mail,
              imapOAuth,
              use?.abort.signal,
              witness,
            );
          } catch (err) {
            const mapped = toVaultError(err);
            this.auditUse(
              s,
              secret.id,
              { ...failedDetail, ...witness.facts(), error: mapped.code },
              false,
              attribution,
            );
            throw mapped;
          }

          this.auditUse(
            s,
            secret.id,
            {
              context: "imap",
              ...execution.auditDetails,
              ...witness.facts(),
              ...(execution.sanitized ? { sanitized: true } : {}),
            },
            true,
            attribution,
          );
          return execution.result;
        }

        case "websocket": {
          // A failed row keeps `sent` as the attempt (a message was supplied)
          // and the result-derived `received` at zero — the same
          // attempt-plus-zero-counter shape the smtp/imap failures use.
          const failedDetail = {
            context: "websocket",
            ...buildWsAuditDetails(action, { messages: [], close_code: null }),
          };

          const witness = new TlsWitness();
          let execution: WebsocketExecution;
          try {
            execution = await s.websocketExecutor(
              action,
              value,
              policy,
              use?.abort.signal,
              witness,
            );
          } catch (err) {
            const mapped = toVaultError(err);
            this.auditUse(
              s,
              secret.id,
              { ...failedDetail, ...witness.facts(), error: mapped.code },
              false,
              attribution,
            );
            throw mapped;
          }

          const result = execution.result;
          this.auditUse(
            s,
            secret.id,
            {
              context: "websocket",
              ...buildWsAuditDetails(action, result),
              ...witness.facts(),
              ...(execution.sanitized ? { sanitized: true } : {}),
            },
            true,
            attribution,
          );
          return result;
        }

        case "sftp": {
          if (action.operation === "render") {
            throw new Error("an sftp render returns before the decrypt and never reaches this arm");
          }
          const config = this.auditedLoad(s, secret.id, faultRow, attribution, () =>
            this.loadConnectionConfig(s, secret.id, value),
          );
          // Every SftpAuditDetails field the builder writes is request- or
          // policy-derived (host, operation, remote/local paths; the
          // policy's two isolation flags — no result-derived counter to zero on a
          // denial), so the same projection covers the attempt and the outcome
          // (the zero-counter rule of a failed row, applied where nothing needs
          // zeroing). The six
          // result-derived keys (`sanitized`, `descendant_sweep`, `tree_kill`,
          // `strict_tree_exit`, `isolation_mechanism`, `fs_isolation_mechanism`) are folded in
          // below onto a row whose spawn returned a result — a success, or a
          // graceful non-throwing failure such as PROCESS_TIMEOUT; a throw —
          // before the spawn, or from the injector after it — reaches the catch
          // arm, whose row carries the request- and policy-derived keys only.
          const auditDetail = { context: "sftp", ...buildSftpAuditDetails(action, policy) };

          let execution: SftpExecution;
          try {
            execution = await s.sftpExecutor(action, value, policy, config, {
              vaultFiles: [this.options.dbPath, this.options.sessionPath],
              ...(this.daemonPaths !== undefined ? { daemon: this.daemonPaths } : {}),
              signal: use?.abort.signal,
            });
          } catch (err) {
            const mapped = toVaultError(err);
            this.auditUse(s, secret.id, { ...auditDetail, error: mapped.code }, false, attribution);
            throw mapped;
          }
          const result = execution.result;
          const spawnedDetail = {
            ...auditDetail,
            ...(execution.sanitized ? { sanitized: true } : {}),
            ...(execution.descendantSweep ? { descendant_sweep: execution.descendantSweep } : {}),
            ...(execution.treeKill ? { tree_kill: execution.treeKill } : {}),
            ...(execution.strictTreeExit ? { strict_tree_exit: true } : {}),
            ...(execution.isolationMechanism
              ? { isolation_mechanism: execution.isolationMechanism }
              : {}),
            ...(execution.fsIsolationMechanism
              ? { fs_isolation_mechanism: execution.fsIsolationMechanism }
              : {}),
          };

          // A process-shaped result can carry a graceful, non-throwing
          // failure (e.g. PROCESS_TIMEOUT) in `error` — mirrors the ssh arm's
          // own `error === undefined` success test.
          this.auditUse(
            s,
            secret.id,
            result.error ? { ...spawnedDetail, error: result.error } : spawnedDetail,
            result.error === undefined,
            attribution,
          );
          return result;
        }

        case "docker_registry": {
          // Reached only after `assertDockerIsolationAllowed` above cleared the
          // action — a docker × isolation secret is refused before this arm.
          // Every DockerAuditDetails field the builder writes is request-derived
          // (the registry is parsed from the image, plus image + operation — no
          // result-derived counter to zero on a denial), so the same projection
          // covers the attempt and the outcome, exactly like the sftp arm.
          // The four result-derived keys (`sanitized`, `descendant_sweep`,
          // `tree_kill`, `strict_tree_exit`) are folded in below onto whichever
          // row the spawn produced — a success, or a graceful non-throwing
          // failure such as PROCESS_TIMEOUT; a refusal row (the catch arm,
          // which never reached a spawn) is never flagged.
          const auditDetail = { context: "docker_registry", ...buildDockerAuditDetails(action) };

          let execution: DockerExecution;
          try {
            execution = await s.dockerExecutor(action, value, policy, use?.abort.signal);
          } catch (err) {
            const mapped = toVaultError(err);
            this.auditUse(s, secret.id, { ...auditDetail, error: mapped.code }, false, attribution);
            throw mapped;
          }
          const result = execution.result;
          const spawnedDetail = {
            ...auditDetail,
            ...(execution.sanitized ? { sanitized: true } : {}),
            ...(execution.descendantSweep ? { descendant_sweep: execution.descendantSweep } : {}),
            ...(execution.treeKill ? { tree_kill: execution.treeKill } : {}),
            ...(execution.strictTreeExit ? { strict_tree_exit: true } : {}),
          };

          // A process-shaped result can carry a graceful, non-throwing failure
          // (a PROCESS_TIMEOUT) in `error`; a non-zero docker exit throws
          // DOCKER_OPERATION_FAILED and is handled on the catch arm above.
          this.auditUse(
            s,
            secret.id,
            result.error ? { ...spawnedDetail, error: result.error } : spawnedDetail,
            result.error === undefined,
            attribution,
          );
          return result;
        }

        default:
          return assertNever(action, vaultText`action type`, echoField(action, "type"));
      }
    } catch (err) {
      // The choke point: every thrown error leaves this method as a
      // VaultError, a recorded one written from its record and the action as
      // copied at the door, any other with the credential stripped from
      // message and details. The injector-authored arms audit the VaultErrors
      // they throw; a raw throw provably had no row, so it gets the engine's.
      // An audit write that fails here is itself routed through the
      // same throw — the failure to record replaces the original error,
      // redacted. A bootstrap's error is never scanned: a recorded one
      // leaves from its record, any other with its code and one fixed text,
      // since a password stripped from a text the reader knows shows where it
      // occurs.
      // Judged again once, and never where the use has been ended: there the logger answers the row
      // below with the ending. A signal a last judgement's arm did not turn gets that row.
      if (err instanceof OlderStateSignal && !last && use?.ending === undefined) throw err;
      if (!isRecordedRefusal(err)) {
        try {
          this.auditUse(
            s,
            secret.id,
            { handle, context: action.type, error: ErrorCode.INTERNAL_ERROR },
            false,
            attribution,
          );
        } catch (auditErr) {
          const unrecorded =
            auditErr instanceof VaultError
              ? auditErr
              : VaultError.internalError(vaultText`the audit write failed unexpectedly`);
          if (plan !== undefined) throw leaveFixed(unrecorded, { action, handle });
          throw leaveError(unrecorded, [textOf(value)], { action, handle });
        }
      }
      const thrown = toVaultError(err);
      if (plan !== undefined) throw leaveFixed(thrown, { action, handle });
      throw leaveError(thrown, [textOf(value)], { action, handle });
    } finally {
      wipeBuffer(value);
    }
  }

  /**
   * The question an `mcp` use is asked where it takes its seat (`McpConnectionRegistry.acquire`):
   * whether the store still holds what the use read. What the store holds now is the newer side,
   * whoever wrote it, this process or another.
   */
  private storeHolds(s: UnlockedState, secretId: string, read: StateRows): boolean {
    try {
      const secret = s.store.getSecret(secretId);
      const now: StateRows = {
        secret,
        token:
          secret?.type === SecretType.OAUTH_TOKEN ? s.store.getOAuthToken(secretId) : undefined,
        policy: s.store.getInjectionPolicy(secretId),
        mcp: s.store.getMcpServer(secretId),
      };
      return stateMark(now) === stateMark(read);
    } catch (err) {
      // A raw fault would reach the injector as a failed connect, its message in the answer.
      throw toVaultError(err);
    }
  }

  /**
   * The value of the secret a call judged: a handle that has come to name
   * another secret meanwhile is `SECRET_REVOKED`, that secret's value wiped.
   * Where `read` is given, it takes the row the value was read from.
   */
  private async decryptJudged(
    s: UnlockedState,
    handle: string,
    secretId: string,
    read?: StateRows,
  ): Promise<Uint8Array> {
    let resolvedId: string | undefined;
    try {
      const value = await s.secretManager.getSecretValue(handle, (id, secret) => {
        resolvedId = id;
        if (read !== undefined) read.secret = secret;
      });
      if (resolvedId !== secretId) {
        wipeBuffer(value);
        throw VaultError.secretRevoked(handle);
      }
      return value;
    } catch (err) {
      if (resolvedId !== undefined && resolvedId !== secretId) {
        throw VaultError.secretRevoked(handle);
      }
      throw err;
    }
  }

  /**
   * Admit a request on a consumer's trusted proxy socket: a caller that is no
   * trusted socket's (`proxySocketCaller`) is refused `INVALID_INPUT`, a
   * sealed vault `VAULT_LOCKED`, an agent the registry does not hold
   * `AGENT_NOT_FOUND` and one that is not active `AGENT_INACTIVE`. It writes
   * no row: its caller records the refusal.
   */
  assertProxyConsumer(caller: CallerContext): void {
    if (!isProxySocketCaller(caller)) {
      throw VaultError.invalidInput("assertProxyConsumer needs a trusted socket's caller");
    }
    const s = this.assertUnlocked();
    s.agentRegistry.assertActive(caller.principal_id);
  }

  /**
   * Whether the egress proxy brokers a secret the caller may use to `origin`,
   * an `https:` origin as the URL parser spells it: a secret the caller's
   * principals hold `use` or `admin` on, usable now by `assertUsable`'s rule,
   * whose policy has `proxy` and whose URL allowlist names that scheme, host
   * and port. It decrypts policies alone and writes no row — the CONNECT it is
   * a step of records itself. Another origin is `INVALID_INPUT`, a sealed
   * vault `VAULT_LOCKED`, any other fault `INTERNAL_ERROR` with a fixed text.
   */
  proxyBrokersAuthority(caller: CallerContext, origin: string): boolean {
    const url = httpsOriginUrl(origin);
    if (url === null) {
      throw VaultError.invalidInput("proxyBrokersAuthority needs an https origin");
    }
    try {
      const s = this.assertUnlocked();
      const grants = s.policyEngine.grantedPermissionsBySecret(this.callerPrincipals(caller));
      for (const [secretId, held] of grants) {
        if (!held.has("use") && !held.has("admin")) continue;
        const secret = s.store.getSecret(secretId);
        if (!secret || !isUsableNow(secret)) continue;
        const policy = this.loadInjectionPolicy(s, secretId);
        if (policy.proxy && allowlistNamesAuthority(url, policy.url_allowlist)) return true;
      }
      return false;
    } catch (err) {
      if (err instanceof VaultError && err.code === ErrorCode.VAULT_LOCKED) throw err;
      throw VaultError.internalError(vaultText`the blind tunnel's admission failed unexpectedly`);
    }
  }

  /**
   * Resolve one egress-proxy placeholder for one brokered request (design
   * M4). `use_secret`'s ladder for a token caller — resolve the handle, the
   * caller's `use` grant, the secret's status, each refusal the failed
   * `secret.use` row `use_secret` writes, `context: "proxy"` — then a render
   * entry, the bootstrap block, a bootstrap mark, the secret's `proxy` opt-in,
   * the path opt-in (a placeholder in a path segment only with its `pathPrefix`
   * the policy's `proxy_path_prefix`, any other placement only under a policy
   * that names none), the judgement of the target's plain
   * reading, the URL allowlist over the origin and path of its TLS reading
   * where the plain one does not hold, and the policy's `pq_key_exchange`,
   * which neither a plain reading nor a Node without the groups can meet and
   * whose refusal ends the secret's stdio MCP child, as `use_secret`'s guard
   * does, all before the credential is decrypted
   * or an OAuth token refreshed (no credential can satisfy them: the docker,
   * SMTP and IMAP guards' placement); the two opt-ins and the allowlist are
   * each refused with a failed row and a message naming the TLS reading's
   * origin, never the path's prefix or the query. Behind the decrypt or the
   * refresh the caller and its grant are judged again (`judgeAgain`). Once the plain
   * reading holds, every later row of the request names its `http://` origin
   * with `plain_http`; every row before it, and every row of a request on its
   * TLS reading, names the TLS one. The lease carries a copy of the value — the
   * engine wipes its own before returning, the proxy wipes the copy after the
   * swap and `complete` wipes it again — the handle's `http.ca_pem` pin on the
   * TLS reading, `plainHttp` on the plain one, `pqKeyExchange` where the policy
   * holds the field, and `pathPrefix` where the
   * target's path placement was admitted. The request's one success or
   * failure row is `complete`'s, written after the upstream exchange as the
   * HTTP injector writes its row after the response; a lease still open when
   * the vault seals is recorded then, `VAULT_LOCKED`, by `wipeKeys`. A caller
   * marked `tokenless` must be a trusted socket's (`INVALID_INPUT` without a
   * row) and its agent registered and active, checked before the handle is
   * resolved: `AGENT_NOT_FOUND` or `AGENT_INACTIVE` with one failed
   * `secret.use` row and no secret id. The judgement, from the caller's test to
   * the read of the CA pin, is the one `checkForProxy` runs too
   * (`judgeProxyRequest`), where it stamps, ends and terminates nothing.
   */
  async resolveForProxy(
    handle: string,
    caller: CallerContext,
    target: ProxyTarget,
  ): Promise<ProxyLease> {
    const { s, read, url, judged } = this.beginProxyCall(caller, target, BY_USE);
    let value: Uint8Array | undefined;
    let use: OpenUse | undefined;
    try {
      const admitted = await this.judgeProxyRequest(s, handle, caller, read, url, BY_USE, judged);
      this.assertCallKeys(s);
      const { secret, policy, request, denied, plainHttp, caPem, pathPrefix } = admitted;
      let { attribution } = admitted;
      // Read with the judgement, ahead of the waits below: behind them the name
      // can be another registration's.
      const agentId = keptRecordAgentId(s.agentRegistry, caller);

      use = this.openUse(s, secret.id, handle, { ...request }, attribution);
      attribution = use.attribution;
      try {
        try {
          if (secret.type === SecretType.OAUTH_TOKEN) {
            const accessToken = await this.getOAuthAccessToken(secret.id, handle, caller, s);
            value = new TextEncoder().encode(accessToken);
          } else {
            value = await this.decryptJudged(s, handle, secret.id);
          }
        } catch (err) {
          this.auditDenied(
            s,
            AuditEventType.SECRET_USE,
            err,
            denied,
            secret.id,
            caller,
            attribution,
          );
          await this.terminateAfterRow(s, secret.id, "secret_unusable", attribution);
          throw toVaultError(err);
        }
        this.assertCallKeys(s);
        // A seal during the awaits above has drained the open leases already: no
        // lease opens on a sealed engine.
        this.assertUnlocked();
        assertNotEnded(use);
        const refused = this.judgeAgain(s, secret.id, caller, denied, handle, attribution);
        if (refused !== undefined) {
          // Dropped as well as wiped: the pass at the exit scans an error's text for a value.
          wipeBuffer(value);
          value = undefined;
          throw await refused;
        }
        return this.openProxyLease(
          secret.id,
          value.slice(),
          caPem,
          request,
          attribution,
          plainHttp,
          policy.pq_key_exchange,
          pathPrefix,
          {
            key: keptRecordKey(secret.id, caller),
            version: secret.version,
            ctIv: Buffer.from(secret.ct_iv).toString("hex"),
            agentId,
            entries: Object.freeze([...policy.kept_response_headers]),
          },
        );
      } finally {
        this.openUses.delete(use);
      }
    } catch (err) {
      throw leaveDecrypted(
        this.netAnswer(
          s,
          err,
          judged.request,
          judged.secret?.id,
          caller,
          vaultText`the proxy resolution failed unexpectedly`,
          BY_USE.eventType,
          use?.attribution,
        ),
        value,
        handle,
      );
    } finally {
      if (value !== undefined) wipeBuffer(value);
    }
  }

  /**
   * Whether a use of the secret through the egress proxy would pass, asked
   * without the use: `resolveForProxy`'s judgement (`judgeProxyRequest`), run
   * by the check, answers `{ allowed: true }` or `{ allowed: false, error }`,
   * the code the use would answer this caller, concealed as the use conceals
   * it, and `policy_updated_at`, the policy row's own time, once the `use`
   * grant has passed and a row stands. It decrypts no value and opens no use;
   * a lazy expiry and a bootstrap mark are reported, never stamped or ended,
   * and no MCP child is terminated. One `secret.check` row a check, with the use
   * row's request detail, is written before the answer: a refusal's by the
   * judgement, an admission's here — a row that cannot be written gives no
   * verdict. A missing or malformed caller (in its own words), a malformed
   * target, a sealed vault and every code the judgement does not refuse with
   * throw as from the use; an error that is no `VaultError` leaves after one
   * failed row as `INTERNAL_ERROR` in the words of the step that met it. It
   * runs no name lookup, no OAuth refresh and no upstream request.
   */
  async checkForProxy(
    handle: string,
    caller: CallerContext,
    target: ProxyTarget,
  ): Promise<ProxyUseCheck> {
    const { s, read, url, judged } = this.beginProxyCall(caller, target, BY_CHECK);
    let admitted: ProxyAdmitted;
    try {
      admitted = await this.judgeProxyRequest(s, handle, caller, read, url, BY_CHECK, judged);
    } catch (err) {
      if (err instanceof VaultError && PROXY_JUDGEMENT_REFUSALS.has(err.code)) {
        return { allowed: false, error: err.code, ...policyTime(judged) };
      }
      throw this.netAnswer(
        s,
        err,
        judged.request,
        judged.secret?.id,
        caller,
        vaultText`the proxy check failed unexpectedly`,
        BY_CHECK.eventType,
      );
    }
    this.assertCallKeys(s);
    this.auditUse(
      s,
      admitted.secret.id,
      { ...admitted.request },
      true,
      admitted.attribution,
      BY_CHECK.eventType,
    );
    return { allowed: true, ...policyTime(judged) };
  }

  /**
   * The steps before the proxy's judgement, the use's and the check's, in this
   * order and each refused with no row: a caller (`INVALID_INPUT` in
   * `judging`'s words — a caller-less call would read as the trusted local path
   * and skip the grant check), the target read once and judged (the malformed
   * target's text), the vault unlocked (`VAULT_LOCKED`), which slides the
   * session as any admitted request does.
   */
  private beginProxyCall(caller: CallerContext, target: ProxyTarget, judging: Judging): ProxyCall {
    if (!caller) {
      throw VaultError.invalidInput(judging.words.missing);
    }
    const { read, url } = readProxyTarget(target);
    const s = this.assertUnlocked();
    return { s, read, url, judged: { request: proxyRequestDetail(read) } };
  }

  /**
   * The judgement of one brokered request, from the caller's test to the read
   * of the CA pin, that `resolveForProxy` acts on and `checkForProxy` records:
   * the trusted socket's caller (`assertProxyCaller`), the handle and its
   * concealment, the `use` grant, the vault-managed certificate, the status, a
   * render entry, the bootstrap block and mark, the `proxy` opt-in, the path
   * opt-in, the plain reading, the URL allowlist and the policy's
   * `pq_key_exchange` against the reading and this Node, in that order, then the
   * TLS reading's CA pin read, whose fault the use would meet. Each refusal
   * writes its failed row under `judging`'s event type and throws; `judging`
   * alone decides whether the steps act — a lazy expiry stamped, a secret
   * ended at a mark, the MCP child terminated after a refusal — or report.
   * `judged` carries the request, the secret and the policy row's time to the
   * caller's net and verdict. Its return is a wait: each caller tests the seal
   * of its keys behind it.
   */
  private async judgeProxyRequest(
    s: UnlockedState,
    handle: string,
    caller: CallerContext,
    read: ProxyTarget,
    url: URL,
    judging: Judging,
    judged: ProxyJudged,
  ): Promise<ProxyAdmitted> {
    const { eventType } = judging;
    const { origin, pathPrefix } = read;
    let request = judged.request;
    let denied = { handle, ...request };
    this.assertProxyCaller(s, caller, {
      eventType,
      detail: denied,
      unread: judging.words.unread,
      marked: judging.words.marked,
    });
    let secret: Secret;
    try {
      secret = await s.secretManager.resolveHandle(handle);
    } catch (err) {
      this.assertCallKeys(s);
      this.refuseEndedCaller(s, caller, eventType, denied);
      this.auditDenied(s, eventType, err, denied, undefined, caller);
      const concealed = await this.concealHandleError(s, err, handle, caller);
      this.assertCallKeys(s);
      throw concealed;
    }
    judged.secret = secret;
    this.assertCallKeys(s);
    this.refuseEndedCaller(s, caller, eventType, denied, secret.id);

    const attribution = attributionFromCaller(caller, this.sessionId);
    try {
      this.checkResolvedCallerPolicy(s, secret.id, caller, "use", eventType, denied, handle);
    } catch (err) {
      if (judging.acts) {
        if (isRecordedRefusal(err)) {
          await this.terminateAfterRow(s, secret.id, "use_denied", attribution);
        } else {
          await s.mcpRegistry.terminate(secret.id, "use_denied", attribution);
        }
      }
      throw err;
    }

    const policy = this.auditedLoad(
      s,
      secret.id,
      request,
      attribution,
      () => this.loadInjectionPolicy(s, secret.id, judged),
      eventType,
    );
    if (policy.pq_key_exchange) {
      request = { ...request, pq_key_exchange: true };
      judged.request = request;
      denied = { handle, ...request };
    }
    try {
      if (isVaultManagedCertificate(s.store, secret)) {
        throw VaultError.certValueUnsupported(handle);
      }
      s.secretManager.assertUsable(secret, handle, {
        pending:
          secret.type === SecretType.OAUTH_TOKEN
            ? () => VaultError.oauthNotConfigured("OAuth flow not completed")
            : undefined,
        stamp: judging.acts,
      });
    } catch (err) {
      this.auditDenied(s, eventType, err, denied, secret.id, caller);
      if (judging.acts) {
        await this.terminateAfterRow(s, secret.id, "secret_unusable", attribution);
      }
      throw toVaultError(err);
    }

    this.refuseRenderOnly(s, secret.id, policy, request, attribution, judging);
    this.refuseBootstrapOnly(s, secret.id, policy, request, attribution, judging);
    const refusal = await this.refuseOnBootstrapMark(
      s,
      secret,
      handle,
      request,
      caller,
      attribution,
      judging,
    );
    this.assertCallKeys(s);
    if (refusal !== undefined) throw refusal;
    if (!policy.proxy) {
      this.auditUse(
        s,
        secret.id,
        { ...request, error: ErrorCode.PROXY_PLACEHOLDER_DENIED },
        false,
        attribution,
        eventType,
      );
      throw VaultError.proxyPlaceholderDenied(origin);
    }
    if (
      pathPrefix !== undefined
        ? pathPrefix !== policy.proxy_path_prefix
        : policy.proxy_path_prefix !== null
    ) {
      this.auditUse(
        s,
        secret.id,
        { ...request, error: ErrorCode.PROXY_PLACEHOLDER_DENIED },
        false,
        attribution,
        eventType,
      );
      throw pathPrefix !== undefined
        ? VaultError.proxyPathPlacementDenied(origin)
        : VaultError.proxyPathOnlyDenied(origin);
    }
    const plainUrl = plainTargetUrl(read);
    const plainHttp =
      plainUrl !== null &&
      !allowlistNamesAuthority(url, policy.url_allowlist) &&
      matchesPlainUpstream(plainUrl, policy.url_allowlist) &&
      this.showsNoHttpCa(s, secret.id);
    if (plainHttp) {
      request = { ...request, origin: plainUrl.origin, plain_http: true };
      judged.request = request;
      denied = { handle, ...request };
    } else if (!matchesUrlAllowlist(url.href, policy.url_allowlist)) {
      this.auditUse(
        s,
        secret.id,
        { ...request, error: ErrorCode.URL_NOT_ALLOWED },
        false,
        attribution,
        eventType,
      );
      throw VaultError.urlNotAllowed(origin);
    }
    if (policy.pq_key_exchange) {
      try {
        if (plainHttp) throw VaultError.pqKeyExchangeRequired("context");
        pqTlsOptions();
      } catch (err) {
        if (!isRecordedRefusal(err)) throw err;
        this.auditUse(s, secret.id, { ...request, error: err.code }, false, attribution, eventType);
        if (judging.acts) {
          await this.terminateAfterRow(
            s,
            secret.id,
            "pq_key_exchange_enabled",
            attribution,
            "terminateStdio",
          );
        }
        throw err;
      }
    }
    const caPem = plainHttp
      ? undefined
      : this.auditedLoad(
          s,
          secret.id,
          request,
          attribution,
          () => this.loadConnectionConfig(s, secret.id),
          eventType,
        )?.http?.ca_pem;
    return { secret, policy, request, denied, attribution, plainHttp, caPem, pathPrefix };
  }

  /**
   * The one test of who a proxied caller is (`resolveForProxy`,
   * `checkForProxy`, `keptResponseHeaders`): its `tokenless` mark read once; a
   * marked caller judged by `isProxySocketCaller`, else `INVALID_INPUT` with
   * the method's words and no row (a field whose read throws: its own words),
   * then its agent asked of the registry, an unknown or inactive one refused
   * with one failed row of the method's event type and detail, no secret id.
   */
  private assertProxyCaller(s: UnlockedState, caller: CallerContext, test: ProxyCallerTest): void {
    const tokenless = readProxyInput(() => caller.tokenless !== undefined, test.unread);
    if (!tokenless) return;
    if (!readProxyInput(() => isProxySocketCaller(caller), test.unread)) {
      throw VaultError.invalidInput(test.marked);
    }
    try {
      s.agentRegistry.assertActive(caller.principal_id);
    } catch (err) {
      if (err instanceof VaultError) {
        this.auditDenied(s, test.eventType, err, test.detail, undefined, caller);
      }
      throw err;
    }
  }

  private showsNoHttpCa(s: UnlockedState, secretId: string): boolean {
    try {
      return this.loadConnectionConfig(s, secretId)?.http?.ca_pem === undefined;
    } catch {
      return false;
    }
  }

  /**
   * The lease `resolveForProxy` returns. Its closer writes the request's one
   * `secret.use` row — the HTTP injector's detail shape, the origin and path
   * for the URL — and wipes the value, once: it leaves `openProxyLeases` first,
   * so a second `complete`, or a `complete` after `wipeKeys` drained the set,
   * finds nothing to do. While it is in the set the keys and the logger are the
   * live ones. After the row, and only once it is written, the answer's headers
   * the policy's entries keep go into the caller's record of the secret.
   */
  private openProxyLease(
    secretId: string,
    value: Uint8Array,
    caPem: string | undefined,
    request: Record<string, unknown>,
    attribution: AuditAttribution | undefined,
    plainHttp: boolean,
    pqKeyExchange: boolean,
    pathPrefix: string | undefined,
    kept: KeptHeaderDraw,
  ): ProxyLease {
    const pinned = caPem === undefined ? {} : { ca_pinned: true };
    const close = (outcome: ProxyOutcome): boolean => {
      if (!this.openProxyLeases.delete(close)) return false;
      wipeBuffer(value);
      const facts = outcomeTlsFacts(outcome);
      const detail =
        "status" in outcome
          ? {
              ...request,
              status: outcome.status,
              ...("error" in outcome ? { error: outcome.error } : {}),
              ...pinned,
              ...facts,
              ...(outcome.sanitized ? { sanitized: true } : {}),
            }
          : { ...request, error: outcome.error, ...pinned, ...facts };
      (this.auditLogger as AuditLogger).log(
        withAttribution(
          {
            eventType: AuditEventType.SECRET_USE,
            secretId,
            detail,
            success: !("error" in outcome),
          },
          attribution,
        ),
      );
      keepAnswerHeaders(this.keptHeaderRecords, kept, outcome);
      return true;
    };
    this.openProxyLeases.add(close);
    return {
      value,
      ...(caPem === undefined ? {} : { caPem }),
      ...(plainHttp ? { plainHttp: true as const } : {}),
      ...(pqKeyExchange ? { pqKeyExchange: true as const } : {}),
      ...(kept.entries.length > 0 ? { keptHeaders: Object.freeze([...kept.entries]) } : {}),
      ...(pathPrefix === undefined ? {} : { pathPrefix }),
      complete: (outcome) => {
        // Completion slide, as useSecret's: the request ends with a fresh window.
        if (close(outcome)) this.touchSession();
      },
    };
  }

  /**
   * What the egress proxy kept of a secret's named response headers from the
   * answers to the brokered requests of the caller's principal: each name's last
   * value with the time and the status of the answer that carried it, and the
   * names whose last value was too long to keep. A caller-less call is
   * `INVALID_INPUT`, a sealed vault `VAULT_LOCKED`; a caller marked `tokenless`
   * meets the test `resolveForProxy` makes (`assertProxyCaller`, in the read's
   * own words and rows); then the handle is resolved,
   * concealed and the caller's `use` grant asked (`resolveForConfig`), a revoked
   * secret refused `SECRET_REVOKED` and its record forgotten, a record of
   * another stored value or of an earlier registration of the agent's name
   * forgotten, and the stored policy loaded: a name its
   * `kept_response_headers` no longer keep is forgotten before the answer. It
   * asks nothing else of the secret's status or policy, so it says nothing about
   * whether a use would pass. One `secret.read` row, `{ handle, kept:
   * "response_headers", count }`, `count` the names in `headers` (an omitted
   * name is not counted) and never a name or a value, is written before the
   * answer; each refusal past the caller's test leaves its failed row, and an
   * error that is no `VaultError` before that row one failed row and
   * `INTERNAL_ERROR`.
   */
  async keptResponseHeaders(handle: string, caller: CallerContext): Promise<KeptResponseHeaders> {
    if (!caller) {
      throw VaultError.invalidInput("keptResponseHeaders needs the caller of the request");
    }
    const s = this.assertUnlocked();
    const detail = { handle, kept: "response_headers" };
    let secret: Secret | undefined;
    let served: KeptResponseHeaders;
    try {
      this.assertProxyCaller(s, caller, {
        eventType: AuditEventType.SECRET_READ,
        detail,
        unread: "keptResponseHeaders needs a caller whose fields can be read",
        marked: "keptResponseHeaders needs a trusted socket's caller",
      });
      secret = await this.resolveForConfig(
        s,
        handle,
        caller,
        "use",
        AuditEventType.SECRET_READ,
        detail,
        (found) => (secret = found),
      );
      this.assertCallKeys(s);
      const key = keptRecordKey(secret.id, caller);
      if (secret.status === SecretStatus.REVOKED) {
        this.keptHeaderRecords.delete(key);
        const revoked = VaultError.secretRevoked(echoHandle(handle));
        this.auditDenied(s, AuditEventType.SECRET_READ, revoked, detail, secret.id, caller);
        throw revoked;
      }
      const record = currentKeptRecord(
        this.keptHeaderRecords,
        key,
        secret.version,
        Buffer.from(secret.ct_iv).toString("hex"),
        keptRecordAgentId(s.agentRegistry, caller),
      );
      const policy = this.loadInjectionPolicy(s, secret.id);
      served = servedKeptHeaders(record, policy.kept_response_headers);
    } catch (err) {
      throw this.netAnswer(
        s,
        err,
        detail,
        secret?.id,
        caller,
        vaultText`the kept-header read failed unexpectedly`,
        AuditEventType.SECRET_READ,
      );
    }
    this.auditConfigRead(s, secret.id, caller, {
      ...detail,
      count: Object.keys(served.headers).length,
    });
    return served;
  }

  /**
   * The identities a consumer's ssh-agent socket lists (deployment model B,
   * M5): the public half of every SSH key on which the consumer holds `use`
   * (or `admin`), whose policy opts into the socket (`ssh_agent_socket`) and
   * holds no render entry, no bootstrap block and no `pq_key_exchange`, which
   * carries no bootstrap mark and which is active, each under its handle — and
   * on a bound connection only those whose pinned `ssh.known_hosts` holds the
   * bound host key (the pin alone — `host_allowlist` is judged at the
   * signature, so ssh offers the key and a refusal is recorded). It draws on the
   * consumer's listing bucket, then writes one `vault.read` row; a deactivated
   * or unregistered consumer is served nothing (a failed row), a value that is
   * no loadable private key is skipped. Only these keys are ever decrypted, each
   * once per stored value, and wiped. A secret whose own stored policy,
   * connection config, name or value is faulty (`ENCRYPTION_ERROR`,
   * `VAULT_CORRUPTED`; a name or project that is none, `INVALID_SECRET_NAME`,
   * `INVALID_PROJECT_NAME`) is left out with one failed `secret.read` row, which
   * names the part read and the code, and the others are served. One whose expiry
   * crosses during the enumeration (`SECRET_EXPIRED`, with its ordinary lazy
   * `secret.expire` row) fails that request, the transition then dropping it —
   * the decrypt's `await` stands outside the derivation's `try` for that
   * reason.
   */
  async listAgentSocketIdentities(
    caller: CallerContext,
    binding: AgentBinding | null,
  ): Promise<AgentIdentity[]> {
    if (!isAgentSocketCaller(caller)) {
      throw VaultError.invalidInput("listAgentSocketIdentities needs an agent socket's caller");
    }
    // A listing is no use of a secret: it keeps no session alive (polled without a token).
    const s = this.assertUnlockedWithoutSlide();
    this.agentSocketLimiter.checkSecret(`listing:${caller.principal_id}`, true);
    try {
      const fingerprint =
        binding === null ? {} : { host_key_fingerprint: sshKeyFingerprint(binding.hostKeyBlob) };
      const read = { operation: "agent_socket_identities", bound: binding !== null };
      const refused = (): boolean => {
        try {
          this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { ...read, ...fingerprint });
          return false;
        } catch (err) {
          if (err instanceof VaultError && CALLER_REFUSALS.has(err.code)) return true;
          throw err;
        }
      };
      if (refused()) return [];
      const leftOut: LeftOut = (secretId, fault, part) =>
        this.auditDenied(s, AuditEventType.SECRET_READ, fault, part, secretId, caller);
      let keys: AgentSocketKey[];
      try {
        keys = await this.agentSocketKeys(s, caller, leftOut);
      } catch (err) {
        this.assertCallKeys(s);
        throw err;
      }
      // A seal during a decrypt: the keys are gone, so is the answer.
      this.assertUnlockedWithoutSlide();
      this.assertCallKeys(s);
      if (refused()) return [];
      const pinned = (
        { secret, policy }: AgentSocketKey,
        { hostKeyBlob }: AgentBinding,
      ): boolean => {
        try {
          return this.agentSocketHost(s, secret.id, policy, hostKeyBlob) !== null;
        } catch (err) {
          leftOut(secret.id, storedFault(err), { config: "connection" });
          return false;
        }
      };
      const listed = keys
        .filter((key) => binding === null || pinned(key, binding))
        .map((key) => ({ publicKeyBlob: key.publicKeyBlob, comment: key.handle }));
      this.auditVaultRead(s, caller, { ...read, count: listed.length, ...fingerprint });
      return listed;
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the listing failed unexpectedly`);
    }
  }

  /**
   * Sign one request on a consumer's ssh-agent socket (deployment model B,
   * M5). `use_secret`'s ladder for the consumer: the registry gate (the
   * socket has no token to revoke, so a deactivation takes effect here), the
   * key blob to the secret holding it, the `use` grant, the status, a render
   * entry, the bootstrap block, a bootstrap mark, the `ssh_agent_socket` opt-in,
   * `pq_key_exchange` beside it (the setter refuses the pair; a stored one is
   * not signed for, since the consumer's own ssh picks the exchange) — then the
   * binding, on the engine's own parse of the bytes it signs (the responder
   * parses nothing): not refused for forwarding, bound
   * (`session-bind@openssh.com`), the data a userauth request (`not_userauth`
   * else) for this key of the bound session — its session identifier, its key
   * and a hostbound host key the bound ones (`session_mismatch` else) — and the
   * bound host key pinned by the secret's `ssh.known_hosts` for a name
   * `host_allowlist` admits: the first such name in pin order is the host, else
   * the first pinned name is refused `HOST_NOT_ALLOWED`. A bracketed pin names
   * its host unbracketed — `[2001:db8::1]:22` is the host `2001:db8::1`, the
   * spelling the allowlist must carry and the row records. Every refusal is the
   * failed `secret.use` row `use_secret` writes, before the key is decrypted, but
   * the gate's and the grant's asked again behind the decrypt (`judgeAgain`);
   * the signature's one row names the host as the pin spells it and the key
   * type. No row and no message carries the key, the signature, the session
   * identifier, the data or the user name. A blob the vault has not derived
   * since it unlocked is the concealed `SECRET_NOT_FOUND`, its row the key's
   * fingerprint.
   */
  async signForAgentSocket(caller: CallerContext, request: AgentSignRequest): Promise<Buffer> {
    if (!isAgentSocketCaller(caller)) {
      throw VaultError.invalidInput("signForAgentSocket needs an agent socket's caller");
    }
    // Only the signature slides the session (below); a refusal keeps none alive.
    const s = this.assertUnlockedWithoutSlide();
    this.agentSocketLimiter.checkSecret(`sign:${caller.principal_id}`, true);
    let failed: {
      detail: Record<string, unknown>;
      secretId?: string;
      attribution?: AuditAttribution;
    } = { detail: { context: "ssh_agent" } };
    let handle: string | undefined;
    let value: Uint8Array | undefined;
    try {
      const { flags, binding, forwarding } = request;
      const keyBlob = Buffer.from(request.keyBlob);
      const data = Buffer.from(request.data);
      const unresolved = { context: "ssh_agent", key_fingerprint: sshKeyFingerprint(keyBlob) };
      failed = { detail: unresolved };

      const agent = s.agentRegistry.findByName(caller.principal_id);
      if (agent?.status !== AgentStatus.ACTIVE) {
        const err = agent
          ? VaultError.agentInactive(agent.name)
          : VaultError.agentNotFound(caller.principal_id);
        this.auditDenied(s, AuditEventType.SECRET_USE, err, unresolved, undefined, caller);
        throw err;
      }

      let servable: AgentSocketKey[];
      try {
        servable = await this.agentSocketKeys(s, caller);
      } catch (err) {
        this.assertCallKeys(s);
        throw err;
      }
      this.assertUnlockedWithoutSlide();
      this.assertCallKeys(s);
      const served = servable.find((key) => key.publicKeyBlob.equals(keyBlob));
      const secret = served?.secret ?? this.agentSocketDerivedSecret(s, keyBlob);
      this.refuseEndedCaller(s, caller, AuditEventType.SECRET_USE, unresolved, secret?.id);
      if (secret === undefined) {
        const err = VaultError.secretNotFound();
        this.auditDenied(s, AuditEventType.SECRET_USE, err, unresolved, undefined, caller);
        throw err;
      }
      const detail = { context: "ssh_agent", key_type: new SshReader(keyBlob).readCString() };
      let attribution = attributionFromCaller(caller, this.sessionId);
      handle =
        served?.handle ??
        this.auditedLoad(s, secret.id, detail, attribution, () => this.handleOf(s, secret));
      failed = { detail, secretId: secret.id };
      const denied = { handle, ...detail };

      try {
        this.checkResolvedCallerPolicy(
          s,
          secret.id,
          caller,
          "use",
          AuditEventType.SECRET_USE,
          denied,
          handle,
        );
      } catch (err) {
        if (isRecordedRefusal(err)) {
          await this.terminateAfterRow(s, secret.id, "use_denied", attribution);
        } else {
          await s.mcpRegistry.terminate(secret.id, "use_denied", attribution);
        }
        throw err;
      }
      // After the grant, so a consumer without one cannot drain the key's bucket;
      // refused like the other interfaces' limits, before any row.
      this.agentSocketLimiter.checkSecret(secret.id, true);
      try {
        s.secretManager.assertUsable(secret, handle);
      } catch (err) {
        this.auditDenied(s, AuditEventType.SECRET_USE, err, denied, secret.id, caller);
        await this.terminateAfterRow(s, secret.id, "secret_unusable", attribution);
        throw toVaultError(err);
      }

      const refuse = (err: VaultError, extra: Record<string, unknown> = {}): VaultError => {
        this.auditUse(s, secret.id, { ...detail, ...extra, error: err.code }, false, attribution);
        return err;
      };
      const unbound = (reason: SshAgentUnboundReason): VaultError =>
        refuse(VaultError.sshAgentUnbound(reason), { reason });

      const policy = this.auditedLoad(s, secret.id, detail, attribution, () =>
        this.loadInjectionPolicy(s, secret.id),
      );
      attribution = attributionUnderPolicy(attribution, policy);
      failed = { detail, secretId: secret.id, attribution };
      if (policy.render.entries.length > 0) throw refuse(VaultError.renderOnlyKey());
      if (policy.ssh_bootstrap !== null) {
        throw refuse(VaultError.sshBootstrapNotAllowed("bootstrap_only"));
      }
      const refusal = await this.refuseOnBootstrapMark(
        s,
        secret,
        handle,
        detail,
        caller,
        attribution,
      );
      this.assertCallKeys(s);
      if (refusal !== undefined) throw refusal;
      if (!policy.ssh_agent_socket) {
        throw refuse(
          VaultError.accessDenied(
            "the secret is not enabled for the agent socket (harpoc secret allow --ssh-agent-socket)",
          ),
          { required_policy: "ssh_agent_socket" },
        );
      }
      if (policy.pq_key_exchange) throw refuse(VaultError.pqKeyExchangeRequired("context"));
      if (forwarding) throw unbound("forwarding");
      if (binding === null) throw unbound("unbound");
      const { sessionId: boundSessionId, hostKeyBlob: boundHostKey } = binding;
      // The engine's own parse of the bytes it signs.
      const userauth = parseUserauthRequest(data);
      if (userauth === null) throw unbound("not_userauth");
      if (
        !userauth.sessionId.equals(boundSessionId) ||
        !userauth.publicKeyBlob.equals(keyBlob) ||
        (userauth.hostKeyBlob !== undefined && !userauth.hostKeyBlob.equals(boundHostKey))
      ) {
        throw unbound("session_mismatch");
      }
      const bound = this.auditedLoad(s, secret.id, detail, attribution, () =>
        this.agentSocketHost(s, secret.id, policy, boundHostKey),
      );
      if (bound === null) throw unbound("host_unpinned");
      const host = { host: bound.host, ...(bound.port !== undefined ? { port: bound.port } : {}) };
      if (!bound.allowed) throw refuse(VaultError.hostNotAllowed(bound.host), host);

      const use = this.openUse(s, secret.id, handle, detail, attribution);
      attribution = use.attribution;
      failed = { detail, secretId: secret.id, attribution };
      let signature: Buffer;
      try {
        try {
          value = await this.decryptJudged(s, handle, secret.id);
        } catch (err) {
          this.auditDenied(
            s,
            AuditEventType.SECRET_USE,
            err,
            denied,
            secret.id,
            caller,
            attribution,
          );
          throw toVaultError(err);
        }
        this.assertCallKeys(s);
        // A seal during the decrypt: no signature leaves a sealed engine.
        this.assertUnlockedWithoutSlide();
        assertNotEnded(use);
        const refused = this.judgeAgain(s, secret.id, caller, denied, handle, attribution);
        if (refused !== undefined) {
          wipeBuffer(value);
          value = undefined;
          throw await refused;
        }
        try {
          const key = loadPrivateKey(
            Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("utf8"),
          );
          if (!key.publicKeyBlob.equals(keyBlob)) throw VaultError.secretNotFound();
          signature = key.sign(data, flags);
        } catch (err) {
          if (err instanceof VaultError && err.code === ErrorCode.VAULT_LOCKED) throw err;
          throw refuse(toVaultError(err), host);
        }
        this.auditUse(s, secret.id, { ...detail, ...host }, true, attribution);
      } finally {
        this.openUses.delete(use);
      }
      // The use slides the session, as useSecret's completion does.
      this.touchSession();
      return signature;
    } catch (err) {
      throw leaveDecrypted(
        this.netAnswer(
          s,
          err,
          failed.detail,
          failed.secretId,
          caller,
          vaultText`the signature failed unexpectedly`,
          AuditEventType.SECRET_USE,
          failed.attribution,
        ),
        value,
        handle,
      );
    } finally {
      if (value !== undefined) wipeBuffer(value);
    }
  }

  /**
   * The keys a consumer's socket may serve, sorted by handle — the identities before the
   * binding's filter. A secret whose own stored policy, name or value is faulty is left out and
   * `leftOut` told of it; the call's keys are judged ahead of that, since under wiped ones every
   * stored text reads as faulty.
   */
  private async agentSocketKeys(
    s: UnlockedState,
    caller: CallerContext,
    leftOut?: LeftOut,
  ): Promise<AgentSocketKey[]> {
    const leaveOut = (
      secretId: string,
      err: unknown,
      part: Record<string, string>,
      faults = STORED_TEXT_FAULTS,
    ): void => {
      this.assertCallKeys(s);
      const fault = storedFault(err, faults);
      leftOut?.(secretId, fault, part);
    };
    const keys: AgentSocketKey[] = [];
    const grants = s.policyEngine.grantedPermissionsBySecret(this.callerPrincipals(caller));
    for (const [secretId, held] of grants) {
      if (!held.has("use") && !held.has("admin")) continue;
      const secret = s.store.getSecret(secretId);
      if (!secret || !isServableNow(secret) || isVaultManagedCertificate(s.store, secret)) continue;
      let policy: InjectionPolicy;
      try {
        policy = this.loadInjectionPolicy(s, secretId);
      } catch (err) {
        leaveOut(secretId, err, { config: "injection" });
        continue;
      }
      if (policy.render.entries.length > 0) continue;
      if (policy.ssh_bootstrap !== null) continue;
      if (s.store.readBootstrapMark(secretId) !== undefined) continue;
      if (!policy.ssh_agent_socket) continue;
      if (policy.pq_key_exchange) continue;
      let handle: string;
      try {
        handle = this.handleOf(s, secret);
      } catch (err) {
        leaveOut(secretId, err, { config: "name" }, STORED_HANDLE_FAULTS);
        continue;
      }
      let publicKeyBlob: Buffer | null;
      let resolvedId: string | undefined;
      try {
        publicKeyBlob = await this.agentSocketPublicKey(
          s,
          secret,
          handle,
          (id) => (resolvedId = id),
        );
      } catch (err) {
        // The handle can have come to name another secret, whose fault is not this one's.
        if (resolvedId !== secretId) throw err;
        leaveOut(secretId, err, { action: "get_value" });
        continue;
      }
      if (publicKeyBlob !== null) keys.push({ secret, handle, policy, publicKeyBlob });
    }
    return keys.sort((a, b) => (a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0));
  }

  /**
   * A key secret's public half, derived from the private key once per stored
   * value and kept (public material only) — null, kept too, for a value that is
   * no loadable private key. The decrypted value is wiped at once. `onResolved`
   * is told the id of the secret the handle names, ahead of the decrypt.
   */
  private async agentSocketPublicKey(
    s: UnlockedState,
    secret: Secret,
    handle: string,
    onResolved: (secretId: string) => void,
  ): Promise<Buffer | null> {
    const ctIv = Buffer.from(secret.ct_iv).toString("hex");
    const known = this.agentSocketBlobs.get(secret.id);
    if (known && known.version === secret.version && known.ctIv === ctIv) {
      return known.publicKeyBlob;
    }
    let resolvedId: string | undefined;
    const value = await s.secretManager.getSecretValue(handle, (id) => {
      resolvedId = id;
      onResolved(id);
    });
    let publicKeyBlob: Buffer | null = null;
    try {
      if (resolvedId !== secret.id) return null;
      publicKeyBlob = loadPrivateKey(
        Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("utf8"),
      ).publicKeyBlob;
    } catch {
      // Not a loadable private key (a password opted in by mistake): never listed.
    } finally {
      wipeBuffer(value);
    }
    this.agentSocketBlobs.set(secret.id, { version: secret.version, ctIv, publicKeyBlob });
    return publicKeyBlob;
  }

  /**
   * The secret a key blob was derived from since the vault unlocked, while it
   * still stores that value — a key this caller's socket does not serve, which
   * the ladder then refuses with its own code and the real id.
   */
  private agentSocketDerivedSecret(s: UnlockedState, keyBlob: Buffer): Secret | undefined {
    for (const [secretId, known] of this.agentSocketBlobs) {
      if (known.publicKeyBlob === null || !known.publicKeyBlob.equals(keyBlob)) continue;
      const secret = s.store.getSecret(secretId);
      if (
        secret !== undefined &&
        secret.version === known.version &&
        Buffer.from(secret.ct_iv).toString("hex") === known.ctIv
      ) {
        return secret;
      }
    }
    return undefined;
  }

  /**
   * The host a binding's host key names through the secret's pinned
   * `ssh.known_hosts` lines (the SSH context's own no-TOFU pin;
   * `hostsForHostKey`, in pin order): the first named host `host_allowlist`
   * admits, else the first named host, not allowed — or null when no pinned
   * line names one (none holds the key, or a `@revoked` line does).
   */
  private agentSocketHost(
    s: UnlockedState,
    secretId: string,
    policy: InjectionPolicy,
    hostKeyBlob: Buffer,
  ): { host: string; port?: number; allowed: boolean } | null {
    const lines = this.loadConnectionConfig(s, secretId)?.ssh?.known_hosts ?? [];
    const matches = hostsForHostKey(lines, hostKeyBlob);
    const admitted = matches.find((match) =>
      matchesHostAllowlist(match.host, policy.host_allowlist),
    );
    const named = admitted ?? matches[0];
    return named === undefined ? null : { ...named, allowed: admitted !== undefined };
  }

  /** A stored secret's handle, as `listSecrets` spells it. */
  private handleOf(s: UnlockedState, secret: Secret): string {
    return formatHandle(
      decryptName(s.kek, secret.name_encrypted, secret.name_iv, secret.name_tag, secret.id),
      secret.project ?? undefined,
    );
  }

  /**
   * Refuse a `docker_registry` action on a secret demanding process isolation.
   * Engine-level and pre-dispatch: unlike the platform-capability
   * refusals, this one is architectural — the Docker daemon, not the spawned
   * CLI, performs the registry egress and writes the layers, and the daemon
   * socket survives `unshare -rn`. Fail closed, audited like every denial.
   * Network takes precedence when both flags are set, matching the terminate
   * reason in setInjectionPolicy.
   */
  private assertDockerIsolationAllowed(
    s: UnlockedState,
    action: UseSecretAction,
    policy: InjectionPolicy,
    secretId: string,
    caller: CallerContext | undefined,
    attribution: AuditAttribution | undefined,
  ): void {
    if (action.type !== "docker_registry") return;
    const wantsNetwork = policy.network_isolation === true;
    if (!wantsNetwork && policy.fs_isolation !== true) return;

    const err = wantsNetwork
      ? VaultError.networkIsolationUnavailable(
          "network isolation cannot be enforced across the Docker daemon boundary — the daemon, " +
            "not the spawned CLI, performs registry egress; remove the requirement via: " +
            "secret allow <handle> --no-network-isolation",
        )
      : VaultError.fsIsolationUnavailable(
          "filesystem isolation cannot be enforced across the Docker daemon boundary — the " +
            "daemon, not the spawned CLI, writes the image layers; remove the requirement via: " +
            "secret allow <handle> --no-fs-isolation",
        );

    this.auditDenied(
      s,
      AuditEventType.SECRET_USE,
      err,
      {
        context: "docker_registry",
        ...(typeof action.image === "string" ? { image: action.image } : {}),
        operation: action.operation,
        ...(wantsNetwork ? { network_isolation: true } : { fs_isolation: true }),
      },
      secretId,
      caller,
      attribution,
    );
    throw err;
  }

  /**
   * Refuse an `smtp` action whose STARTTLS leg cannot honor the mail
   * connection config's `tls: false` opt-out. The opt-out is an
   * implicit-TLS-mode instruction — the SMTP client ignores it for STARTTLS,
   * which upgrades before authenticating regardless — so honoring it here was
   * never possible; the arm below merely stamped `tls_opt_out: true` on a row
   * whose leg had run encrypted, making the trail assert a plaintext send that
   * never happened. Dead config is refused, not dropped (the imap `account`
   * precedent), and like the docker and imap guards this runs before the
   * dispatch arm, so no credential is produced for a use that is refused.
   *
   * Audited through `auditUse`, not `auditDenied`, for the imap guard's
   * reason: the failed row keeps the smtp contexts' own shape, with
   * `attachment_total_bytes` at zero because nothing was read. It carries no
   * `tls_opt_out`: nothing was sent in the clear, so nothing may claim it was.
   *
   * Runs after `useSecret`'s status check, so an expired, revoked or
   * pending secret has already reported its own status by the time this
   * architectural refusal is reached.
   */
  private assertSmtpUsageAllowed(
    s: UnlockedState,
    handle: string,
    action: UseSecretAction,
    secret: Secret,
    attribution: AuditAttribution | undefined,
  ): void {
    if (action.type !== "smtp" || smtpSecurityOf(action) !== "starttls") return;
    const mail = this.auditedLoad(s, secret.id, { handle, context: action.type }, attribution, () =>
      this.loadConnectionConfig(s, secret.id),
    )?.mail;
    if (mail?.tls !== false) return;

    const err = VaultError.invalidInput(
      "SMTP STARTTLS cannot honor the mail connection config's TLS opt-out (tls: false): " +
        "the STARTTLS leg upgrades before authenticating. Use security: tls to keep the " +
        "opt-out meaningful on the implicit-TLS leg, or remove the mail TLS opt-out from " +
        "this secret's connection config.",
    );
    this.auditUse(
      s,
      secret.id,
      {
        context: "smtp",
        ...buildSmtpAuditDetails(action, attemptedAttachments(action)),
        error: err.code,
      },
      false,
      attribution,
    );
    throw err;
  }

  /**
   * Refuse an `imap` action the vault can never serve, and hand the imap arm
   * the connection config it loaded on the way. Three refusals, in this order:
   *
   * - The IMAP client is implicit-TLS-only, so a mail
   *   `tls: false` opt-out cannot be honored on this leg.
   * - XOAUTH2 needs the mailbox account name,
   *   which the OAuth row does not store — the imap action's `account` field
   *   carries it now, so only an OAuth secret *without* that field refuses.
   *   The mirror image refuses too: `account` on a username:password secret
   *   would be silently dead (that arm's username lives in the value), and
   *   dead config is refused, not dropped (the tls:false precedent above).
   * - An `operation` that is no object with one of the six kinds, or with a
   *   field its kind's schema refuses (`imapOperationRefusal`).
   *
   * The first two are architectural — no credential can satisfy either — so, like
   * `assertDockerIsolationAllowed`, they belong before the value block rather
   * than inside the dispatch arm. That placement is the point: producing the
   * credential first would run a live token refresh (a refresh_token POST plus
   * a persisted rotation and its `oauth.refresh` row) for the OAuth case, and
   * decrypt the value for the TLS case, both for a use that is then refused.
   *
   * Runs after `useSecret`'s status check, so an expired, revoked or
   * pending secret has already reported its own status by the time this
   * architectural refusal is reached.
   *
   * Unlike the docker guard this audits through `auditUse`, not `auditDenied`:
   * the failed-row shape (`context: "imap"` plus the zeroed
   * `buildImapAuditDetails` projection) is the mail contexts' own, and moving
   * the refusal must not change what an operator reads off the trail.
   */
  private assertImapUsageAllowed(
    s: UnlockedState,
    handle: string,
    action: UseSecretAction,
    secret: Secret,
    attribution: AuditAttribution | undefined,
  ): ConnectionConfig | undefined {
    if (action.type !== "imap") return undefined;

    const connection = this.auditedLoad(
      s,
      secret.id,
      { handle, context: action.type },
      attribution,
      () => this.loadConnectionConfig(s, secret.id),
    );
    const mail = connection?.mail;

    // A failed row's details describe the attempt with the result-derived
    // counter at zero: `uid_count` is "what was touched", and a refusal
    // touched nothing.
    const failedDetail = {
      context: "imap",
      ...buildImapAuditDetails(action, { affected: 0 }),
    };

    // The opt-out is refused before any socket rather than silently ignored — a
    // silent no-op would leave the admin believing an opt-out is live, with no
    // trail.
    if (mail?.tls === false) {
      const err = VaultError.invalidInput(
        "IMAP is implicit-TLS-only: the mail connection config's TLS opt-out (tls: false) " +
          "cannot be honored for imap actions. Remove the mail TLS opt-out from this " +
          "secret's connection config, or split the plaintext SMTP leg and the IMAP leg " +
          "onto two secrets.",
      );
      this.auditUse(s, secret.id, { ...failedDetail, error: err.code }, false, attribution);
      throw err;
    }

    // The SMTP context reads the account name off the
    // envelope sender; the imap action's `account` field is its counterpart.
    // Without it the access token has no user to bind to — refused rather
    // than falling through to the password arm, which would put the access
    // token on the wire as an IMAP password.
    if (secret.type === SecretType.OAUTH_TOKEN && action.account === undefined) {
      const err = VaultError.invalidInput(
        "an OAuth-type secret cannot authenticate an imap action without the mailbox " +
          "account name: XOAUTH2 binds the access token to an account. Set the imap " +
          "action's 'account' field to the mailbox address.",
      );
      this.auditUse(s, secret.id, { ...failedDetail, error: err.code }, false, attribution);
      throw err;
    }

    // The mirror image: on the username:password arm the wire username comes
    // from the secret value, so a supplied `account` would be silently dead —
    // refused, not dropped.
    if (secret.type !== SecretType.OAUTH_TOKEN && action.account !== undefined) {
      const err = VaultError.invalidInput(
        "the imap action's 'account' field names the XOAUTH2 identity and is only " +
          "meaningful for an OAuth-type secret: the username:password arm reads its " +
          "username from the secret value. Remove the field or use an OAuth-type secret.",
      );
      this.auditUse(s, secret.id, { ...failedDetail, error: err.code }, false, attribution);
      throw err;
    }

    const operationRefusal = imapOperationRefusal(action);
    if (operationRefusal !== undefined) {
      const err = VaultError.invalidInput(operationRefusal);
      this.auditUse(s, secret.id, { ...failedDetail, error: err.code }, false, attribution);
      throw err;
    }

    return connection;
  }

  /**
   * Hold a use to its policy's `pq_key_exchange`: one the requirement cannot reach by the
   * configuration `stored`, and one over TLS on a Node without the groups, leaves its one failed
   * row and ends the secret's stdio child, which no exchange can reach whoever started it. A
   * connection over HTTP stays: it may have been made with one, and another caller may be using it.
   * But a refused `mcp` use ends it: that refusal rests on the stored configuration and the Node
   * alone, so no later use can have the connection either, and none reaches the comparison in
   * `McpInjector` that would end it. Asked before the decrypt and, by the arms that load `stored` again, after it.
   * It passes in the caller's own turn, `undefined`, so that an arm awaits nothing between the
   * caller's second judgement and its hand-over; a refusal is a promise that rejects with it.
   */
  private assertPqKeyExchangeAllowed(
    s: UnlockedState,
    action: UseSecretAction,
    stored: PqStoredConfig,
    secretId: string,
    row: Record<string, unknown>,
    attribution: AuditAttribution | undefined,
  ): Promise<never> | undefined {
    try {
      assertPqKeyExchange(action, stored);
      return undefined;
    } catch (err) {
      if (!isRecordedRefusal(err)) throw err;
      this.auditUse(s, secretId, { ...row, error: err.code }, false, attribution);
      return this.terminateAfterRow(
        s,
        secretId,
        "pq_key_exchange_enabled",
        attribution,
        action.type === "mcp" ? "terminate" : "terminateStdio",
      ).then(() => {
        throw err;
      });
    }
  }

  private assertTimeoutAllowed(
    s: UnlockedState,
    handle: string,
    action: UseSecretAction,
    secretId: string,
    attribution: AuditAttribution | undefined,
  ): void {
    const refusal = actionTimeoutRefusal(action);
    if (refusal === undefined) return;

    const err = VaultError.invalidInput(refusal);
    this.auditUse(
      s,
      secretId,
      { handle, context: action.type, error: err.code },
      false,
      attribution,
    );
    throw err;
  }

  /** Writes `{ ...row, error: "RENDER_ONLY_KEY" }` (failed, under `judging`'s event type) and throws, where the policy holds a render entry. */
  private refuseRenderOnly(
    s: UnlockedState,
    secretId: string,
    policy: InjectionPolicy,
    row: Record<string, unknown>,
    attribution: AuditAttribution | undefined,
    judging: Judging = BY_USE,
  ): void {
    if (policy.render.entries.length === 0) return;
    const err = VaultError.renderOnlyKey();
    this.auditUse(s, secretId, { ...row, error: err.code }, false, attribution, judging.eventType);
    throw err;
  }

  /** Writes `{ ...row, error: "SSH_BOOTSTRAP_NOT_ALLOWED" }` (failed, under `judging`'s event type) and throws, where the policy holds the block. */
  private refuseBootstrapOnly(
    s: UnlockedState,
    secretId: string,
    policy: InjectionPolicy,
    row: Record<string, unknown>,
    attribution: AuditAttribution | undefined,
    judging: Judging = BY_USE,
  ): void {
    if (policy.ssh_bootstrap === null) return;
    const err = VaultError.sshBootstrapNotAllowed("bootstrap_only");
    this.auditUse(s, secretId, { ...row, error: err.code }, false, attribution, judging.eventType);
    throw err;
  }

  /** Inside the caller's transaction: where the secret's row is not revoked, the status and the `secret.revoke` row `{ handle, reason: "ssh_bootstrap" }`; the mark removed either way. Answers whether it set the status. */
  private endSecretForBootstrap(
    s: UnlockedState,
    secretId: string,
    handle: string,
    caller: CallerContext | undefined,
  ): boolean {
    const row = s.store.getSecret(secretId);
    const ends = row !== undefined && row.status !== SecretStatus.REVOKED;
    if (ends) {
      s.secretManager.revokeResolved(row, (id) => {
        this.auditRevocation(s, id, handle, caller, { reason: "ssh_bootstrap" });
      });
    }
    s.store.clearBootstrapMark(secretId);
    return ends;
  }

  /**
   * A bootstrap mark met by a use: one this engine's running bootstrap holds is refused
   * `SSH_BOOTSTRAP_IN_FLIGHT`; any other ends the secret `SSH_BOOTSTRAP_UNCONFIRMED` with its row
   * in one transaction, its MCP child after — or, judged by the check, is reported with its row
   * (`secret_ended: false`) and ends nothing. Answers the refusal whose row is written.
   */
  private async refuseOnBootstrapMark(
    s: UnlockedState,
    secret: Secret,
    handle: string,
    row: Record<string, unknown>,
    caller: CallerContext | undefined,
    attribution: AuditAttribution | undefined,
    judging: Judging = BY_USE,
  ): Promise<VaultError | undefined> {
    const mark = s.store.readBootstrapMark(secret.id);
    if (mark === undefined) return undefined;
    if (this.bootstrapHolds.get(secret.id) === mark.claim) {
      const err = VaultError.sshBootstrapInFlight();
      this.auditUse(
        s,
        secret.id,
        { ...row, error: err.code },
        false,
        attribution,
        judging.eventType,
      );
      return err;
    }
    const err = VaultError.sshBootstrapUnconfirmed();
    if (!judging.acts) {
      this.auditUse(
        s,
        secret.id,
        { ...row, error: err.code, secret_ended: false, mark_at: mark.at },
        false,
        attribution,
        judging.eventType,
      );
      return err;
    }
    // Without the mark of a use judged a second time: the logger can refuse a marked row, which would
    // roll the secret's end back.
    const unmarked = attribution && withoutUse(attribution);
    const met = s.store.transaction(() => {
      const current = s.store.readBootstrapMark(secret.id);
      if (current === undefined) return false;
      const ended = this.endSecretForBootstrap(s, secret.id, handle, caller);
      this.auditUse(
        s,
        secret.id,
        { ...row, error: err.code, secret_ended: ended, mark_at: current.at },
        false,
        unmarked,
        judging.eventType,
      );
      return true;
    });
    if (!met) return undefined;
    if (attribution?.use !== undefined) attribution.use.recorded = true;
    try {
      await this.endRevokedSecret(s, secret.id, attributionFromCaller(caller, this.sessionId));
    } catch (ended) {
      return toUseError(ended);
    }
    return err;
  }

  /**
   * Judges an ssh bootstrap, before the decrypt and in its order: the block's four tests, the
   * mark, the Windows vault host, `ssh` on `command_allowlist`, the client's version, under
   * `pq_key_exchange` its key exchanges and, for a hybrid key to install or a host pinned by hybrid
   * keys alone, its key types: a client that cannot use the key later must not spend the password
   * on installing it, and one that passes over every pin reaches no host. Each refusal is a failed
   * `secret.use` row of the bootstrap's form `B`, the block's four with a `reason`.
   * The plan carries the block's parsed keys: the action's line only selects one of them.
   */
  private async judgeBootstrapAction(
    s: UnlockedState,
    handle: string,
    action: SshBootstrapAction,
    secret: Secret,
    policy: InjectionPolicy,
    caller: CallerContext | undefined,
    attribution: AuditAttribution | undefined,
  ): Promise<BootstrapPlan> {
    const host: unknown = action.host;
    const user: unknown = action.user;
    const port: unknown = action.port ?? 22;
    const line: unknown = action.public_key;
    const sudoers = action.sudoers === true;
    const sent = typeof line === "string" ? parseSshPublicKey(line, SSH_INSTALL_KEY_TYPES) : null;
    const detail: Record<string, unknown> = {
      context: "ssh",
      operation: "bootstrap",
      host,
      port,
      user,
      ...(sent === null ? {} : { key_fingerprint: sshKeyFingerprint(sent.blob) }),
      sudoers,
    };
    const refuse = (reason: SshBootstrapRefusalReason): VaultError => {
      const err = VaultError.sshBootstrapNotAllowed(reason);
      this.auditUse(s, secret.id, { ...detail, error: err.code, reason }, false, attribution);
      return err;
    };

    const block = policy.ssh_bootstrap;
    if (block === null) throw refuse("no_block");
    const hostKeys = parseBlockKeys(block.host_keys, SSH_HOST_KEY_TYPES);
    const installKeys = parseBlockKeys(block.install_keys, SSH_INSTALL_KEY_TYPES);
    if (host !== block.host || user !== block.user || port !== block.port) throw refuse("target");
    const installKey = sent === null ? undefined : installKeys.find((key) => sameSshKey(key, sent));
    if (installKey === undefined) throw refuse("key");
    if (sudoers && !block.sudoers) throw refuse("sudoers");

    const refusal = await this.refuseOnBootstrapMark(
      s,
      secret,
      handle,
      detail,
      caller,
      attribution,
    );
    this.assertCallKeys(s);
    if (refusal !== undefined) throw refusal;

    let sshPath: string;
    let pqKex: readonly SshPqKex[] = [];
    try {
      s.sshBootstrap.refuseVaultHost();
      sshPath = resolveAndMatchCommand("ssh", policy.command_allowlist, controlledPathDirs());
      await s.sshBootstrap.refuseOldClient(sshPath, policy.env_allowlist);
      if (policy.pq_key_exchange) {
        pqKex = await s.sshBootstrap.refuseClassicalClient(sshPath, policy.env_allowlist);
      }
      await s.sshBootstrap.refuseClientWithoutKeyType(
        sshPath,
        policy.env_allowlist,
        installKey.type,
        hybridKeysAlone(hostKeys),
      );
    } catch (err) {
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      if (err instanceof VaultError) {
        this.auditUse(s, secret.id, { ...detail, error: err.code }, false, attribution);
      }
      throw err;
    }
    if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
    return { block, installKey, hostKeys, sudoers, sshPath, pqKex, detail };
  }

  /**
   * Runs a judged bootstrap, from the dispatch, whose choke point wipes the value and writes a
   * bootstrap's recorded error from its record and any other as its code and one fixed text, so
   * every `VaultError` thrown here is assembled from parts and holds no byte of the host's or of
   * the value: the value's shape; the mark claimed with the row that began, in one transaction that
   * reads the secret's status again; the hold noted before the first wait; one call of the
   * injector; then, only with the keys the call began under, the outcome's transaction — its row,
   * and where the outcome may have installed a key the secret's end — and the status or the
   * refusal.
   */
  private async runSshBootstrap(
    s: UnlockedState,
    handle: string,
    plan: BootstrapPlan,
    secret: Secret,
    policy: InjectionPolicy,
    value: Uint8Array,
    caller: CallerContext | undefined,
    attribution: AuditAttribution | undefined,
  ): Promise<SshBootstrapResult> {
    if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
    const row = plan.detail;
    if (!isSshPassword(value)) {
      const err = VaultError.invalidSshConfig(SSH_PASSWORD_SHAPE_REFUSED);
      this.auditUse(s, secret.id, { ...row, error: err.code }, false, attribution);
      throw err;
    }

    const claim = generateUUIDv7();
    const claimed = s.store.transaction((): BootstrapClaim => {
      const current = s.store.getSecret(secret.id);
      if (
        current === undefined ||
        current.status !== SecretStatus.ACTIVE ||
        (current.expires_at !== null && current.expires_at <= Date.now())
      ) {
        return { kind: "unusable", current };
      }
      if (s.store.claimBootstrapMark(secret.id, claim, Date.now())) {
        this.auditUse(s, secret.id, { ...row, began: true }, true, attribution);
        return { kind: "taken" };
      }
      const mark = s.store.readBootstrapMark(secret.id) ?? { claim: "", at: 0 };
      if (this.bootstrapHolds.get(secret.id) === mark.claim) {
        const error = VaultError.sshBootstrapInFlight();
        this.auditUse(s, secret.id, { ...row, error: error.code }, false, attribution);
        return { kind: "refused", error, endsSecret: false };
      }
      const error = VaultError.sshBootstrapUnconfirmed();
      const ended = this.endSecretForBootstrap(s, secret.id, handle, caller);
      this.auditUse(
        s,
        secret.id,
        { ...row, error: error.code, secret_ended: ended, mark_at: mark.at },
        false,
        attribution,
      );
      return { kind: "refused", error, endsSecret: true };
    });
    if (claimed.kind === "unusable") {
      let refusal: unknown = VaultError.secretRevoked(echoHandle(handle));
      try {
        if (claimed.current !== undefined) s.secretManager.assertUsable(claimed.current, handle);
      } catch (err) {
        refusal = err;
      }
      if (isRecordedRefusal(refusal)) {
        this.auditUse(s, secret.id, { ...row, error: refusal.code }, false, attribution);
        await this.terminateAfterRow(s, secret.id, "secret_unusable", attribution);
      } else {
        await s.mcpRegistry.terminate(secret.id, "secret_unusable", attribution);
      }
      throw refusal;
    }
    if (claimed.kind === "refused") {
      if (claimed.endsSecret) {
        await this.endRevokedSecret(
          s,
          secret.id,
          attributionFromCaller(caller, this.sessionId),
        ).catch((err: unknown) => {
          throw toUseError(err);
        });
      }
      throw claimed.error;
    }
    this.bootstrapHolds.set(secret.id, claim);

    let outcome: BootstrapOutcome;
    let ends: boolean;
    try {
      const abort = new AbortController();
      this.openBootstraps.add(abort);
      try {
        outcome = await s.sshBootstrap.run(
          {
            sshPath: plan.sshPath,
            host: plan.block.host,
            port: plan.block.port,
            user: plan.block.user,
            hostKeys: plan.hostKeys,
            installKey: plan.installKey,
            sudoers: plan.sudoers,
            password: Buffer.from(value.buffer, value.byteOffset, value.byteLength),
            policy,
            pqKex: plan.pqKex,
            budgetMs: SSH_BOOTSTRAP_TIMEOUT_MS,
          },
          abort.signal,
        );
      } catch (err) {
        if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
        if (err instanceof VaultError) {
          this.auditUse(s, secret.id, { ...row, error: err.code }, false, attribution);
        }
        throw err;
      } finally {
        this.openBootstraps.delete(abort);
      }
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      const read = outcome;
      ends = s.store.transaction(() => {
        const mark = s.store.readBootstrapMark(secret.id);
        const held = mark !== undefined && mark.claim === claim;
        const stays = read.kind === "refused" || read.kind === "not_spawned";
        const ending = held && !stays;
        const ended = ending && this.endSecretForBootstrap(s, secret.id, handle, caller);
        if (held && stays) s.store.clearBootstrapMark(secret.id);
        this.auditUse(
          s,
          secret.id,
          bootstrapOutcomeDetail(row, read, ended, !held),
          read.kind === "done",
          attribution,
        );
        return ending;
      });
    } finally {
      if (this.bootstrapHolds.get(secret.id) === claim) this.bootstrapHolds.delete(secret.id);
    }

    if (ends) {
      await this.endRevokedSecret(
        s,
        secret.id,
        attributionFromCaller(caller, this.sessionId),
      ).catch((err: unknown) => {
        throw toUseError(err);
      });
    }
    switch (outcome.kind) {
      case "done":
        return { type: "ssh_bootstrap", key: outcome.key, sudoers: outcome.sudoers };
      case "refused":
      case "not_spawned":
        throw outcome.error;
      default:
        throw VaultError.sshBootstrapUnconfirmed();
    }
  }

  /**
   * Step 2 of an sftp render, before the hold and every decrypt, in this order: the entry by
   * name; the stored entry read (a template, a host key line or a path that does not parse is
   * corruption, without a row); its host under `host_allowlist`; `ssh` resolved; the client's
   * version. Each refusal is one failed row on the key: before the entry is found it carries the
   * context, the operation and a well-formed entry name alone, after it the entry's host, port,
   * user and remote path too; a raw throw is left to the net's row.
   */
  private async judgeRenderAction(
    s: UnlockedState,
    request: RenderRequest,
    secret: Secret,
    policy: InjectionPolicy,
    attribution: AuditAttribution | undefined,
  ): Promise<JudgedEntry> {
    if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
    const refuse = (row: Record<string, unknown>, err: VaultError): VaultError => {
      this.auditUse(s, secret.id, { ...row, error: err.code }, false, attribution);
      return err;
    };
    const name =
      typeof request.entry === "string" && isValidName(request.entry) ? request.entry : undefined;
    const entry =
      name === undefined ? undefined : policy.render.entries.find((e) => e.name === name);
    if (entry === undefined) {
      throw refuse(
        { context: "sftp", operation: "render", ...(name === undefined ? {} : { entry: name }) },
        VaultError.renderEntryNotFound(),
      );
    }
    const template = parseRenderTemplate(entry.template, "stored");
    if (template === null) throw VaultError.vaultCorrupted("a render template does not parse");
    const hostKeys = parseSshPublicKeys(entry.host_keys, SSH_HOST_KEY_TYPES);
    if (hostKeys === null) {
      throw VaultError.vaultCorrupted("a render host key line does not parse");
    }
    if (!isNormalRemotePath(entry.path)) {
      throw VaultError.vaultCorrupted("a render path is not in normal form");
    }
    const row: Record<string, unknown> = {
      context: "sftp",
      host: entry.host,
      port: entry.port,
      user: entry.user,
      operation: "render",
      entry: entry.name,
      remote_path: entry.path,
    };
    if (!matchesHostAllowlist(entry.host, policy.host_allowlist)) {
      throw refuse(row, VaultError.hostNotAllowed());
    }
    let sshPath: string;
    try {
      sshPath = await resolveRenderClient(policy);
      await s.sftpRender.refuseOldClient(sshPath, policy.env_allowlist);
    } catch (err) {
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      if (err instanceof VaultError) throw refuse(row, err);
      throw err;
    }
    if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
    return {
      entry,
      template,
      slots: distinctRenderSlots(template),
      digest: renderEntryDigest(entry),
      sshPath,
      hybridPins: hybridKeysAlone(hostKeys),
      row,
    };
  }

  /**
   * Step 4 for one slot handle, in this order: the token's scope on the handle's
   * text, the resolution, the `use` grant, the slot's secret and policy, the approval of the
   * entry as this call loaded it, and last the slot limiter. A refusal of the first five is one
   * failed row `J` with its real code — on the slot's secret from the resolution on — with the
   * use path's end of a live child beside it, and reaches the caller as `RENDER_SLOT_REFUSED`;
   * a lock and the limiter's refusal leave as they are, with no row. A caller that has ended is
   * refused ahead of each of the five with its one row `J` and ends no child; a token's end leaves
   * as itself.
   */
  private async judgeRenderSlot(
    s: UnlockedState,
    slotHandle: string,
    key: { id: string; handle: string; entry: string; digest: string },
    caller: CallerContext | undefined,
    by: RenderAttribution,
  ): Promise<JudgedSlot> {
    let attribution = by.current();
    const row = {
      handle: slotHandle,
      context: "sftp",
      operation: "render",
      entry: key.entry,
      key: key.handle,
    };
    let slotId: string | undefined;
    let recorded = false;
    const refuse = async (err: unknown, ends?: string): Promise<never> => {
      this.auditDenied(s, AuditEventType.SECRET_USE, err, row, slotId, caller, attribution);
      recorded = true;
      if (ends !== undefined) await s.mcpRegistry.terminate(slotId as string, ends, attribution);
      throw err;
    };
    const askCaller = (): void => {
      try {
        this.refuseEndedCaller(s, caller, AuditEventType.SECRET_USE, row, slotId, attribution);
      } catch (err) {
        recorded = isRecordedRefusal(err);
        throw err;
      }
    };
    try {
      askCaller();
      if (caller !== undefined) {
        const parsed = parseHandle(slotHandle);
        if (tokenScopeRefusal(caller, parsed.project, parsed.name) !== undefined) {
          throw VaultError.accessDenied("Token does not grant access to this secret");
        }
      }
      let slot: Secret;
      try {
        slot = await s.secretManager.resolveHandle(slotHandle);
      } catch (err) {
        if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
        askCaller();
        throw err;
      }
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      slotId = slot.id;
      askCaller();

      try {
        this.checkResolvedCallerPolicy(
          s,
          slot.id,
          caller,
          "use",
          AuditEventType.SECRET_USE,
          row,
          slotHandle,
          attribution,
        );
      } catch (err) {
        if (!isRecordedRefusal(err)) throw err;
        recorded = true;
        await s.mcpRegistry.terminate(slot.id, "use_denied", attribution);
        throw err;
      }

      if (isVaultManagedCertificate(s.store, slot)) {
        await refuse(VaultError.certValueUnsupported(slotHandle), "secret_unusable");
      }
      if (slot.type === SecretType.OAUTH_TOKEN) await refuse(VaultError.renderSlotUnsupported());
      try {
        s.secretManager.assertUsable(slot, slotHandle);
      } catch (err) {
        await refuse(err, "secret_unusable");
      }

      const slotPolicy = this.loadInjectionPolicy(s, slot.id);
      by.underPolicy(slotPolicy);
      attribution = by.current();
      try {
        this.refuseBootstrapOnly(s, slot.id, slotPolicy, row, attribution);
      } catch (err) {
        if (!isRecordedRefusal(err)) throw err;
        recorded = true;
        await s.mcpRegistry.terminate(slot.id, "ssh_bootstrap_enabled", attribution);
        throw err;
      }
      const refusal = await this.refuseOnBootstrapMark(
        s,
        slot,
        slotHandle,
        row,
        caller,
        attribution,
      );
      if (refusal !== undefined) {
        recorded = true;
        throw refusal;
      }
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      if (slotPolicy.render.entries.length > 0) {
        await refuse(VaultError.renderSlotUnsupported(), "render_enabled");
      }
      if (slot.id === key.id) await refuse(VaultError.renderSlotUnsupported());
      if (slotPolicy.network_isolation) await refuse(VaultError.renderSlotUnsupported());

      const approved = slotPolicy.render.approvals.some(
        (granted) =>
          granted.key === key.id && granted.entry === key.entry && granted.digest === key.digest,
      );
      if (!approved) await refuse(VaultError.renderNotApproved());

      if (caller !== undefined) {
        this.renderSlotLimiter.checkSecret(
          `${caller.principal_type}:${caller.principal_id}:${slot.id}`,
          true,
        );
      }
      return {
        handle: slotHandle,
        id: slot.id,
        fsIsolation: slotPolicy.fs_isolation,
        strictTreeExit: slotPolicy.strict_tree_exit,
        pqKeyExchange: slotPolicy.pq_key_exchange,
      };
    } catch (err) {
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      if (
        err instanceof VaultError &&
        (err.code === ErrorCode.VAULT_LOCKED ||
          err.code === ErrorCode.RATE_LIMIT_EXCEEDED ||
          TOKEN_ENDS.has(err.code))
      ) {
        throw err;
      }
      if (!recorded) {
        this.auditDenied(s, AuditEventType.SECRET_USE, err, row, slotId, caller, attribution);
      }
      throw VaultError.renderSlotRefused();
    }
  }

  /**
   * An sftp render after the handle's own ladder (steps 2 to 7): the entry's
   * judgement; the hold on its host, port and path; every slot judged before anything is
   * decrypted; the client's key exchanges, where the key's or a slot's policy requires the
   * post-quantum one, and its key types, where every pin is a hybrid key; the registration; the
   * key's decrypt and each slot's, bound to the judged ids; the caller judged again, on the key and
   * on each slot; each value's shape and the content in one buffer; the one spawn; then `K` and
   * every `S` in one transaction. From the registration on exactly one of the call, the call's own
   * seal and `wipeKeys`' seal writes those rows; after a seal every way out answers `VAULT_LOCKED`.
   * From the key's decrypt on, every way out is passed once: a recorded error leaves from its
   * record, any other with its code and one fixed text, since a marker in a text the vault wrote
   * would show where a value is part of it. The key's own decrypt failure leaves as it stands,
   * since no value of the call is in use at that point, and so does the second judgement's refusal
   * of the caller or of the key's grant, which reads as the first's. It is called before the generic
   * decrypt and never reaches the dispatch's choke point: its rows, its wipes and its error texts
   * are its own.
   */
  private async runSftpRender(
    s: UnlockedState,
    handle: string,
    request: RenderRequest,
    secret: Secret,
    policy: InjectionPolicy,
    caller: CallerContext | undefined,
    attribution: RenderAttribution,
  ): Promise<SftpRenderResult> {
    const judged = await this.judgeRenderAction(s, request, secret, policy, attribution.current());
    if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
    const held = RenderCall.hold(
      {
        s,
        handle,
        request,
        secret,
        policy,
        attribution,
        renderHolds: this.renderHolds,
        openRenders: this.openRenders,
        holdsCallKeys: () => this.holdsCallKeys(s),
        auditUse: (secretId, detail, success) =>
          this.auditUse(s, secretId, detail, success, attribution.current()),
        judgeSlot: (slotHandle, key) =>
          this.judgeRenderSlot(s, slotHandle, key, caller, attribution),
        callerRefusal: (secretId, target, onHolds) =>
          this.callerRefusal(s, secretId, caller, "use", target, onHolds),
      },
      judged,
    );
    try {
      const slots = await RenderCall.judgeSlots(held);
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
      const render = new RenderCall(held, slots);
      await render.judgeClient();
      render.register();
      try {
        const keyValue = await render.decryptKey();
        const values = await render.decryptSlots();
        const refused = render.judgeAgain();
        if (refused !== undefined) throw await refused;
        const { keyPem, content } = render.compose(keyValue, values);
        const run = await render.run(keyPem, content);
        render.read(run);
        return { type: "sftp_render", status: "written" };
      } catch (err) {
        throw render.net(err);
      }
    } finally {
      RenderCall.wipe(held);
    }
  }

  /** Whether the engine still holds the keys a call began under: unlocked, and its live audit logger the call's. */
  private holdsCallKeys(s: UnlockedState): boolean {
    return this.state === VaultState.UNLOCKED && this.auditLogger === s.auditLogger;
  }

  /** The seal of the call's own logger, not the engine's state: in `lock()`'s window the keys still live. */
  private assertCallKeys(s: UnlockedState): void {
    if (s.auditLogger.sealed) throw VaultError.vaultLocked();
  }

  /** Register a use immediately before its value block; its call removes it once the use is over. */
  private openUse(
    s: UnlockedState,
    secretId: string,
    handle: string,
    detail: Record<string, unknown>,
    attribution: AuditAttribution | undefined,
  ): OpenUse {
    const entry: OpenUse = {
      recorded: false,
      secretId,
      handle,
      detail,
      attribution: {},
      logger: s.auditLogger,
      abort: new AbortController(),
    };
    entry.attribution = { ...attribution, use: entry };
    this.openUses.add(entry);
    return entry;
  }

  /**
   * End an open use: its signal aborted, its one failed row written, `detail` with `ending`'s code,
   * and the use marked with `ending`, which answers from then on. A use whose row is written is left
   * alone and returns what it had. One whose ending's row cannot be written is ended without a row:
   * what its context still reports would name the abort, not its cause.
   */
  private endUse(use: OpenUse, ending: VaultError, detail: Record<string, unknown>): void {
    if (use.recorded) return;
    use.abort.abort();
    try {
      use.logger.log(
        withAttribution(
          {
            eventType: AuditEventType.SECRET_USE,
            secretId: use.secretId,
            detail: { ...detail, error: ending.code },
            success: false,
          },
          withoutUse(use.attribution),
        ),
      );
    } finally {
      use.recorded = true;
      use.ending = ending;
      this.openUses.forgetRegistration(use);
    }
  }

  /**
   * Write the `secret.use` row for a context whose injector returns a
   * metadata-only projection instead of logging its own row (the v1.3
   * mail/WebSocket contexts). Same envelope the injector-written
   * rows use, so attribution and the encrypted detail stay identical. The
   * proxy's check writes its `secret.check` rows through it (`eventType`).
   */
  private auditUse(
    s: UnlockedState,
    secretId: string,
    detail: Record<string, unknown>,
    success: boolean,
    attribution: AuditAttribution | undefined,
    eventType: AuditEventType = AuditEventType.SECRET_USE,
  ): void {
    s.auditLogger.log(withAttribution({ eventType, secretId, detail, success }, attribution));
  }

  /** The nets take a `VaultError`'s row as written, so a load's fault on a use, a check or a signature gets its failed row here. */
  private auditedLoad<T>(
    s: UnlockedState,
    secretId: string,
    detail: Record<string, unknown>,
    attribution: AuditAttribution | undefined,
    load: () => T,
    eventType: AuditEventType = AuditEventType.SECRET_USE,
  ): T {
    try {
      return load();
    } catch (err) {
      if (isRecordedRefusal(err)) {
        this.auditUse(s, secretId, { ...detail, error: err.code }, false, attribution, eventType);
      }
      throw err;
    }
  }

  /**
   * Load a secret's injection policy, decrypting the allowlists. Returns empty
   * allowlists when no policy is set — and every allowlist denies by default,
   * so an unconfigured secret is usable in no target context
   * until an administrator writes its policy. A stored blob is parsed strictly:
   * the writer always emits all nineteen fields, so a miss (other
   * than the post-baseline `strict_tree_exit`, `proxy`, `ssh_agent_socket`,
   * `local_dirs`, `ssh_bootstrap`, `render`, `kept_response_headers`,
   * `proxy_path_prefix` and `pq_key_exchange`, defaulted below) or an extra
   * key (other than `local_dirs`'s first name `sftp_local_dirs` standing
   * alone, moved below) is corruption. Where `timed` is given, it takes the
   * `updated_at` of the row a policy was read from (the proxy's check:
   * `policy_updated_at`); where `read` is given, it takes the row itself.
   */
  private loadInjectionPolicy(
    s: UnlockedState,
    secretId: string,
    timed?: { policyUpdatedAt?: number },
    read?: StateRows,
  ): InjectionPolicy {
    const row = s.store.getInjectionPolicy(secretId);
    if (read !== undefined) read.policy = row;
    if (!row) {
      return {
        url_allowlist: [],
        command_allowlist: [],
        env_allowlist: [],
        host_allowlist: [],
        response_mode: "filtered",
        response_header_allowlist: [],
        network_isolation: false,
        fs_isolation: false,
        smtp_recipient_allowlist: [],
        imap_read_only: false,
        strict_tree_exit: false,
        proxy: false,
        ssh_agent_socket: false,
        local_dirs: [],
        ssh_bootstrap: null,
        render: { entries: [], approvals: [] },
        kept_response_headers: [],
        proxy_path_prefix: null,
        pq_key_exchange: false,
      };
    }
    const text = decryptText(
      s.kek,
      row.policy_encrypted,
      row.policy_iv,
      row.policy_tag,
      AAD_INJECTION_POLICY(secretId),
    );
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      throw VaultError.vaultCorrupted(`injection policy for secret ${secretId} is not JSON`);
    }
    // The post-baseline fields (`POLICY_READ_DEFAULTS`): blobs written by the
    // prepared v1.5.0 tree carry the baseline ten, blobs written before the
    // egress proxy eleven, blobs written before the agent socket twelve, blobs
    // written before the local directories thirteen, blobs written before the
    // bootstrap block fourteen, blobs written before the render field fifteen,
    // blobs written before the kept response headers and the path prefix
    // sixteen, blobs written before the post-quantum requirement eighteen, so
    // these nine fields — and only these — default on read; no rewrite (policy
    // writes are POLICY_GRANT events). The writer writes all nineteen; any
    // other miss stays corruption. `local_dirs`'s first name `sftp_local_dirs`,
    // standing alone, moves first.
    if (typeof raw === "object" && raw !== null && !Array.isArray(raw)) {
      const blob = raw as Record<string, unknown>;
      if (Object.hasOwn(blob, "sftp_local_dirs") && !Object.hasOwn(blob, "local_dirs")) {
        blob["local_dirs"] = blob["sftp_local_dirs"];
        delete blob["sftp_local_dirs"];
      }
      for (const [key, value] of POLICY_READ_DEFAULTS) {
        if (!Object.hasOwn(blob, key)) blob[key] = value();
      }
    }
    const parsed = injectionPolicySchema.safeParse(raw);
    if (!parsed.success) {
      const paths = parsed.error.issues.map((issue) => issue.path.join(".") || "<root>");
      throw VaultError.vaultCorrupted(
        `injection policy for secret ${secretId} is malformed (${paths.join(", ")})`,
      );
    }
    if (timed !== undefined) timed.policyUpdatedAt = row.updated_at;
    return parsed.data;
  }

  /**
   * Set (or replace) a secret's injection policy. Trusted administrative
   * operation — the allowlists are encrypted under the KEK.
   *
   * Command-allowlist entries naming a known interpreter (thesis §4.5.3)
   * collapse the L2/L3 capability-ladder split for this secret, so a newly
   * added interpreter entry is refused unless the caller passes
   * `options.acknowledge_interpreters`; the refusal and any acknowledged
   * addition are both audited. Entries already on the stored allowlist are
   * not re-gated — re-asserting them is not an addition.
   *
   * An entry is gated on its own name and on the binary it resolves to on
   * this host's controlled PATH (a symlink to `sh` is `sh`), which is the
   * parity the use-time gate already has; a resolution failure is ignored —
   * such an entry cannot spawn.
   */
  async setInjectionPolicy(
    handle: string,
    policy: InjectionPolicyInput,
    options?: SetInjectionPolicyOptions,
    caller?: CallerContext,
  ): Promise<void> {
    const validated = injectionPolicyInputSchema.safeParse(policy);
    if (!validated.success) {
      throw VaultError.schemaValidation(
        `Invalid injection policy: ${renderSchemaIssues(validated.error)}`,
      );
    }
    const input = validated.data;

    const s = this.assertUnlocked();
    // Configuration of a secret is itself gated and the injection policy
    // is the widening half of it: the allowlists bound where the
    // credential may go, so loosening them needs the same grant as writing a
    // policy row — `admin`, at the interface and per secret. Before the stored
    // policy is decrypted, before the interpreter gate, before any registry
    // terminate.
    const denied = { policy: "injection", handle };
    const secret = await this.resolveForConfig(
      s,
      handle,
      caller,
      "admin",
      AuditEventType.POLICY_GRANT,
      denied,
    );

    const refuse = (message: string, reason: string): never =>
      this.refuseAudited(
        s,
        AuditEventType.POLICY_GRANT,
        VaultError.invalidInput(message),
        { policy: "injection", handle, reason },
        caller,
        { secretId: secret.id },
      );
    if (input.ssh_bootstrap !== null) {
      if (secret.type !== SecretType.API_KEY) {
        refuse("ssh_bootstrap needs a secret of type api_key", "ssh_bootstrap_secret_type");
      }
      if (input.proxy) {
        refuse("ssh_bootstrap cannot stand beside proxy", "ssh_bootstrap_with_proxy");
      }
      if (input.ssh_agent_socket) {
        refuse(
          "ssh_bootstrap cannot stand beside ssh_agent_socket",
          "ssh_bootstrap_with_ssh_agent_socket",
        );
      }
    }
    if (input.render.entries.length > 0) {
      if (input.render.approvals.length > 0) {
        refuse(
          "render entries cannot stand beside render approvals",
          "render_entries_with_approvals",
        );
      }
      if (input.proxy) {
        refuse("render entries cannot stand beside proxy", "render_with_proxy");
      }
      if (input.ssh_agent_socket) {
        refuse(
          "render entries cannot stand beside ssh_agent_socket",
          "render_with_ssh_agent_socket",
        );
      }
      if (input.network_isolation) {
        refuse(
          "render entries cannot stand beside network_isolation",
          "render_with_network_isolation",
        );
      }
      if (input.ssh_bootstrap !== null) {
        refuse("render entries cannot stand beside ssh_bootstrap", "render_with_ssh_bootstrap");
      }
      if (
        input.render.entries.some(
          (entry) => !matchesHostAllowlist(entry.host, input.host_allowlist),
        )
      ) {
        refuse("a render entry's host is not in host_allowlist", "render_host_not_allowed");
      }
    }
    if (input.kept_response_headers.some((entry) => keptEntryNamesOnlyNeverKept(entry))) {
      refuse("kept_response_headers names a header that is never kept", "kept_header_never_kept");
    }
    if (input.pq_key_exchange && input.ssh_agent_socket) {
      refuse(PQ_KEY_EXCHANGE_WITH_AGENT_SOCKET, "pq_key_exchange_with_ssh_agent_socket");
    }

    const before = this.loadInjectionPolicy(s, secret.id);
    const stored = new Set(before.command_allowlist);
    const pathDirs = controlledPathDirs();
    const added = [...new Set(input.command_allowlist.filter((entry) => !stored.has(entry)))];
    // Two tiers, one flag: the raw name first, then the entry
    // resolved on the controlled PATH (a symlink to `sh` is `sh`). An
    // entry is counted in exactly one tier.
    const tierOf = (entry: string): "interpreter" | "wrapper" | null => {
      if (knownInterpreterName(entry) !== null) return "interpreter";
      if (execWrapperName(entry) !== null) return "wrapper";
      const resolved = resolveExecutable(entry, pathDirs);
      if (resolved === null) return null;
      if (knownInterpreterName(resolved) !== null) return "interpreter";
      return execWrapperName(resolved) !== null ? "wrapper" : null;
    };
    const tiers = new Map(added.map((entry) => [entry, tierOf(entry)] as const));
    const addedInterpreters = added.filter((entry) => tiers.get(entry) === "interpreter");
    const addedWrappers = added.filter((entry) => tiers.get(entry) === "wrapper");
    const gated = addedInterpreters.length > 0 || addedWrappers.length > 0;
    if (gated && options?.acknowledge_interpreters !== true) {
      s.auditLogger.log({
        eventType: AuditEventType.POLICY_INTERPRETER_REFUSED,
        secretId: secret.id,
        ...callerColumns(caller),
        detail: {
          policy: "injection",
          interpreters: addedInterpreters,
          exec_wrappers: addedWrappers,
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });
      throw VaultError.interpreterNotAcknowledged(addedInterpreters, addedWrappers);
    }

    // Policy write + audit row(s) in one transaction: the acknowledged-
    // interpreter row commits with the grant it acknowledges.
    const refusal = { eventType: AuditEventType.POLICY_GRANT, detail: denied, secretId: secret.id };
    this.writeUnderCaller(s, caller, refusal, () => {
      this.writeInjectionPolicy(s, secret.id, input, caller);

      if (gated) {
        s.auditLogger.log({
          eventType: AuditEventType.POLICY_INTERPRETER_ACKNOWLEDGED,
          secretId: secret.id,
          ...callerColumns(caller),
          detail: {
            policy: "injection",
            interpreters: addedInterpreters,
            exec_wrappers: addedWrappers,
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });
      }
    });

    // Thesis §4.5.3 layer 4: a live stdio downstream child predates the
    // isolation demand and holds the credential with full egress (and with
    // write access to the filesystem) — leaving it to the next invocation
    // would keep it running until then. A strict-tree-exit demand is the same
    // shape: the live child was spawned under --keep, so its
    // survivors would outlive it. Idempotent no-op when nothing is live; the
    // next use respawns the child wrapped as demanded, and the posture
    // recorded on the registry entry is McpInjector's backstop for a policy
    // tightened from a separate process, whose engine cannot reach this
    // registry; the bootstrap block's is the use path's refusal. A first
    // render entry is the fifth demand: the key serves the render alone, and
    // its backstop is likewise the use path's refusal of any other action
    // (`refuseRenderOnly`). The post-quantum key exchange is the sixth, and the one an HTTP
    // connection meets too: it was dialled without the requirement. Only the write that sets the
    // field ends it, since a later connection has been made under it; its backstop is McpInjector's
    // comparison. One terminate covers every demand; the bootstrap block, a first render entry,
    // network, fs, strict, the key exchange is the precedence.
    const firstRenderEntry = before.render.entries.length === 0 && input.render.entries.length > 0;
    const pqKeyExchangeSet = input.pq_key_exchange && !before.pq_key_exchange;
    if (
      input.ssh_bootstrap !== null ||
      firstRenderEntry ||
      input.network_isolation ||
      input.fs_isolation ||
      input.strict_tree_exit ||
      pqKeyExchangeSet
    ) {
      await s.mcpRegistry.terminate(
        secret.id,
        input.ssh_bootstrap !== null
          ? "ssh_bootstrap_enabled"
          : firstRenderEntry
            ? "render_enabled"
            : input.network_isolation
              ? "network_isolation_enabled"
              : input.fs_isolation
                ? "fs_isolation_enabled"
                : input.strict_tree_exit
                  ? "strict_tree_exit_enabled"
                  : "pq_key_exchange_enabled",
        attributionFromCaller(caller, this.sessionId),
      );
    }
  }

  /** The policy and its `policy.grant` row, inside the caller's transaction. */
  private writeInjectionPolicy(
    s: UnlockedState,
    secretId: string,
    policy: InjectionPolicy,
    caller: CallerContext | undefined,
  ): void {
    const enc = encryptText(s.kek, JSON.stringify(policy), AAD_INJECTION_POLICY(secretId));
    const now = Date.now();
    s.store.upsertInjectionPolicy({
      secret_id: secretId,
      policy_encrypted: enc.ciphertext,
      policy_iv: enc.iv,
      policy_tag: enc.tag,
      created_at: now,
      updated_at: now,
    });

    s.auditLogger.log({
      eventType: AuditEventType.POLICY_GRANT,
      secretId,
      ...callerColumns(caller),
      detail: {
        policy: "injection",
        url_count: policy.url_allowlist.length,
        command_count: policy.command_allowlist.length,
        env_count: policy.env_allowlist.length,
        host_count: policy.host_allowlist.length,
        response_mode: policy.response_mode,
        response_header_count: policy.response_header_allowlist.length,
        network_isolation: policy.network_isolation,
        fs_isolation: policy.fs_isolation,
        recipient_count: policy.smtp_recipient_allowlist.length,
        imap_read_only: policy.imap_read_only,
        strict_tree_exit: policy.strict_tree_exit,
        proxy: policy.proxy,
        ssh_agent_socket: policy.ssh_agent_socket,
        local_dir_count: policy.local_dirs.length,
        ssh_bootstrap: bootstrapBlockDetail(policy.ssh_bootstrap),
        render: renderPolicyDetail(policy.render),
        kept_response_header_count: policy.kept_response_headers.length,
        proxy_path_prefix: policy.proxy_path_prefix,
        pq_key_exchange: policy.pq_key_exchange,
        ...callerInterfaceDetail(caller),
      },
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * Whether the secret is under `pq_key_exchange`, which is written into its policy first where
   * `asked` and lacking. Inside the caller's transaction. No `admin` is asked here, so the field
   * is set on the policy as this transaction reads it, nothing else is changed and a stored
   * requirement is never cleared.
   */
  private withPqKeyExchange(
    s: UnlockedState,
    secretId: string,
    asked: boolean | undefined,
    caller: CallerContext | undefined,
  ): boolean {
    const stored = this.loadInjectionPolicy(s, secretId);
    if (stored.pq_key_exchange || !asked) return stored.pq_key_exchange;
    if (stored.ssh_agent_socket) throw VaultError.invalidInput(PQ_KEY_EXCHANGE_WITH_AGENT_SOCKET);
    this.writeInjectionPolicy(s, secretId, { ...stored, pq_key_exchange: true }, caller);
    return true;
  }

  /** Read a secret's injection policy (empty allowlists when unset). */
  async getInjectionPolicy(handle: string, caller?: CallerContext): Promise<InjectionPolicy> {
    const s = this.assertUnlocked();
    const detail = { handle, config: "injection" };
    let secret: Secret | undefined;
    let policy: InjectionPolicy;
    try {
      secret = await this.resolveForConfig(
        s,
        handle,
        caller,
        "read",
        AuditEventType.SECRET_READ,
        detail,
        (found) => (secret = found),
      );
      this.assertCallKeys(s);
      policy = this.loadInjectionPolicy(s, secret.id);
    } catch (err) {
      throw this.netAnswer(
        s,
        err,
        detail,
        secret?.id,
        caller,
        vaultText`the injection policy read failed unexpectedly`,
        AuditEventType.SECRET_READ,
      );
    }
    this.auditConfigRead(s, secret.id, caller, detail);
    return policy;
  }

  /**
   * Load a secret's downstream MCP server config, or undefined when unset; `value` is the use's
   * decrypted value, if any, and `read`, where given, takes the row.
   */
  private loadMcpServerConfig(
    s: UnlockedState,
    secretId: string,
    value?: Uint8Array,
    read?: StateRows,
  ): McpServerConfig | undefined {
    const row = s.store.getMcpServer(secretId);
    if (read !== undefined) read.mcp = row;
    if (!row) return undefined;
    const text = decryptText(
      s.kek,
      row.config_encrypted,
      row.config_iv,
      row.config_tag,
      AAD_MCP_SERVER_CONFIG(secretId),
    );
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      throw configCorrupted(vaultText`MCP server config`, secretId, value);
    }
    const parsed = mcpServerConfigSchema.safeParse(raw);
    if (!parsed.success) {
      const paths = parsed.error.issues.map(
        (issue) => issue.path.map(String).join(".") || "<root>",
      );
      throw configCorrupted(vaultText`MCP server config`, secretId, value, paths);
    }
    return parsed.data;
  }

  /**
   * Set (or replace) a secret's downstream MCP server config. Trusted
   * administrative operation (CLI/REST only — never an MCP tool); the config
   * is encrypted under the KEK. A live downstream connection for this secret
   * is terminated so the next invocation connects with the new config.
   * `rotate` pins endpoints; a token caller whose stdio config launches
   * anything the stored one did not (a first stdio config, a change from
   * http, or different `args`, `working_directory` or `env_var`) also needs
   * `admin` — in its token scope and on the secret.
   */
  async setMcpServerConfig(
    handle: string,
    config: McpServerConfigInput,
    caller?: CallerContext,
  ): Promise<void> {
    const validated = mcpServerConfigSchema.safeParse(config);
    if (!validated.success) {
      throw VaultError.schemaValidation(
        `Invalid MCP server config: ${renderSchemaIssues(validated.error)}`,
      );
    }

    const s = this.assertUnlocked();
    // Before the terminate below: a denied caller must not be able to kill
    // another principal's live downstream child by calling this repeatedly.
    const eventType = AuditEventType.POLICY_GRANT;
    const denied = { policy: "mcp_server", handle };
    const secret = await this.resolveForConfig(s, handle, caller, "rotate", eventType, denied);
    if (
      caller !== undefined &&
      this.mcpLaunchChanged(this.loadMcpServerConfig(s, secret.id), validated.data)
    ) {
      this.refuseEndedCaller(s, caller, eventType, denied, secret.id);
      if (caller.admin_scope !== true) {
        this.auditScopeRefusal(caller, "setMcpServerConfig", "permission");
        throw VaultError.accessDenied("Token lacks permission: admin");
      }
      this.checkResolvedCallerPolicy(s, secret.id, caller, "admin", eventType, denied, handle);
    }

    const enc = encryptText(
      s.kek,
      JSON.stringify(validated.data),
      AAD_MCP_SERVER_CONFIG(secret.id),
    );
    const now = Date.now();
    this.writeUnderCaller(s, caller, { eventType, detail: denied, secretId: secret.id }, () => {
      s.store.upsertMcpServer({
        secret_id: secret.id,
        config_encrypted: enc.ciphertext,
        config_iv: enc.iv,
        config_tag: enc.tag,
        created_at: now,
        updated_at: now,
      });

      s.auditLogger.log({
        eventType: AuditEventType.POLICY_GRANT,
        secretId: secret.id,
        ...callerColumns(caller),
        detail: {
          policy: "mcp_server",
          server_name: validated.data.server_name,
          transport: validated.data.transport,
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });
    });

    await s.mcpRegistry.terminate(
      secret.id,
      "config_changed",
      attributionFromCaller(caller, this.sessionId),
    );
  }

  private mcpLaunchChanged(stored: McpServerConfig | undefined, next: McpServerConfig): boolean {
    if (next.transport !== "stdio") return false;
    if (stored?.transport !== "stdio") return true;
    const storedArgs = stored.args ?? [];
    const nextArgs = next.args ?? [];
    return (
      stored.env_var !== next.env_var ||
      stored.working_directory !== next.working_directory ||
      storedArgs.length !== nextArgs.length ||
      storedArgs.some((arg, i) => arg !== nextArgs[i])
    );
  }

  /** Read a secret's downstream MCP server config (undefined when unset). */
  async getMcpServerConfig(
    handle: string,
    caller?: CallerContext,
  ): Promise<McpServerConfig | undefined> {
    const s = this.assertUnlocked();
    const detail = { handle, config: "mcp_server" };
    let secret: Secret | undefined;
    let config: McpServerConfig | undefined;
    try {
      secret = await this.resolveForConfig(
        s,
        handle,
        caller,
        "read",
        AuditEventType.SECRET_READ,
        detail,
        (found) => (secret = found),
      );
      this.assertCallKeys(s);
      config = this.loadMcpServerConfig(s, secret.id);
    } catch (err) {
      throw this.netAnswer(
        s,
        err,
        detail,
        secret?.id,
        caller,
        vaultText`the MCP server config read failed unexpectedly`,
        AuditEventType.SECRET_READ,
      );
    }
    this.auditConfigRead(s, secret.id, caller, detail);
    return config;
  }

  /** Remove a secret's downstream MCP server config, terminating any live connection. */
  async deleteMcpServerConfig(handle: string, caller?: CallerContext): Promise<boolean> {
    const s = this.assertUnlocked();
    // Before the terminate: a denied caller must not reach the registry.
    const eventType = AuditEventType.POLICY_REVOKE;
    const denied = { policy: "mcp_server", handle };
    const secret = await this.resolveForConfig(s, handle, caller, "rotate", eventType, denied);
    const refusal = { eventType, detail: denied, secretId: secret.id };
    const removed = this.writeUnderCaller(s, caller, refusal, () => {
      const deleted = s.store.deleteMcpServer(secret.id);
      s.auditLogger.log({
        eventType: AuditEventType.POLICY_REVOKE,
        secretId: secret.id,
        ...callerColumns(caller),
        detail: {
          policy: "mcp_server",
          ...(deleted ? {} : { deleted: false }),
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });
      return deleted;
    });
    await s.mcpRegistry.terminate(
      secret.id,
      "config_removed",
      attributionFromCaller(caller, this.sessionId),
    );
    return removed;
  }

  // ---------------------------------------------------------------------------
  // Connection config (database TLS, SSH host keys, mail TLS, the Git-HTTPS and HTTP CA pins)
  // ---------------------------------------------------------------------------

  /** Load a secret's endpoint-authentication config, or undefined when unset; `value` is the use's decrypted value, if any. */
  private loadConnectionConfig(
    s: UnlockedState,
    secretId: string,
    value?: Uint8Array,
  ): ConnectionConfig | undefined {
    const row = s.store.getConnectionConfig(secretId);
    if (!row) return undefined;
    const text = decryptText(
      s.kek,
      row.config_encrypted,
      row.config_iv,
      row.config_tag,
      AAD_CONNECTION_CONFIG(secretId),
    );
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      throw configCorrupted(vaultText`Connection config`, secretId, value);
    }
    const parsed = connectionConfigSchema.safeParse(raw);
    if (!parsed.success) {
      const paths = parsed.error.issues.map(
        (issue) => issue.path.map(String).join(".") || "<root>",
      );
      throw configCorrupted(vaultText`Connection config`, secretId, value, paths);
    }
    return parsed.data;
  }

  /**
   * Set (or replace) a secret's endpoint-authentication config (database TLS,
   * SSH host keys, mail TLS, the Git-HTTPS and HTTP CA pins). Trusted
   * administrative operation (CLI/REST only — never an MCP tool); encrypted
   * under the KEK.
   */
  async setConnectionConfig(
    handle: string,
    config: ConnectionConfig,
    caller?: CallerContext,
  ): Promise<void> {
    const validated = connectionConfigSchema.safeParse(config);
    if (!validated.success) {
      throw VaultError.schemaValidation(
        `Invalid connection config: ${renderSchemaIssues(validated.error)}`,
      );
    }

    const s = this.assertUnlocked();
    // Endpoint-authentication pins (DB TLS/CA, SSH host keys) bound the
    // allowlist decision — dropping them is a rotate-class change.
    const eventType = AuditEventType.POLICY_GRANT;
    const denied = { policy: "connection", handle };
    const secret = await this.resolveForConfig(s, handle, caller, "rotate", eventType, denied);

    const enc = encryptText(
      s.kek,
      JSON.stringify(validated.data),
      AAD_CONNECTION_CONFIG(secret.id),
    );
    const now = Date.now();
    this.writeUnderCaller(s, caller, { eventType, detail: denied, secretId: secret.id }, () => {
      s.store.upsertConnectionConfig({
        secret_id: secret.id,
        config_encrypted: enc.ciphertext,
        config_iv: enc.iv,
        config_tag: enc.tag,
        created_at: now,
        updated_at: now,
      });

      s.auditLogger.log({
        eventType: AuditEventType.POLICY_GRANT,
        secretId: secret.id,
        ...callerColumns(caller),
        detail: {
          policy: "connection",
          has_database: validated.data.database !== undefined,
          has_ssh: validated.data.ssh !== undefined,
          has_mail: validated.data.mail !== undefined,
          has_git: validated.data.git !== undefined,
          has_http: validated.data.http !== undefined,
          database_tls: validated.data.database?.tls_mode,
          // The mail group carries the TLS decision as a value, not a mode —
          // projected onto the database group's require/disable vocabulary so
          // one audit reader covers both TLS opt-outs.
          mail_tls:
            validated.data.mail === undefined
              ? undefined
              : validated.data.mail.tls === false
                ? "disable"
                : "require",
          known_hosts_count: validated.data.ssh?.known_hosts.length ?? 0,
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });
    });
  }

  /**
   * Read a secret's endpoint-authentication config (undefined when unset).
   * `options.forPermission` overrides the default `read` gate for a caller
   * reading the stored config as part of its own write — `secret connection`
   * merges before it replaces, and gating that read on `read` would refuse the
   * `rotate` grant that authorises the write. The success row is
   * unchanged either way; a refusal's `required_permission` names the
   * permission actually required.
   */
  async getConnectionConfig(
    handle: string,
    caller?: CallerContext,
    options?: { forPermission?: Permission },
  ): Promise<ConnectionConfig | undefined> {
    const s = this.assertUnlocked();
    const detail = { handle, config: "connection" };
    let secret: Secret | undefined;
    let config: ConnectionConfig | undefined;
    try {
      secret = await this.resolveForConfig(
        s,
        handle,
        caller,
        options?.forPermission ?? "read",
        AuditEventType.SECRET_READ,
        detail,
        (found) => (secret = found),
      );
      this.assertCallKeys(s);
      config = this.loadConnectionConfig(s, secret.id);
    } catch (err) {
      throw this.netAnswer(
        s,
        err,
        detail,
        secret?.id,
        caller,
        vaultText`the connection config read failed unexpectedly`,
        AuditEventType.SECRET_READ,
      );
    }
    this.auditConfigRead(s, secret.id, caller, detail);
    return config;
  }

  /** Remove a secret's endpoint-authentication config. */
  async deleteConnectionConfig(handle: string, caller?: CallerContext): Promise<boolean> {
    const s = this.assertUnlocked();
    const eventType = AuditEventType.POLICY_REVOKE;
    const denied = { policy: "connection", handle };
    const secret = await this.resolveForConfig(s, handle, caller, "rotate", eventType, denied);
    const refusal = { eventType, detail: denied, secretId: secret.id };
    return this.writeUnderCaller(s, caller, refusal, () => {
      const deleted = s.store.deleteConnectionConfig(secret.id);
      s.auditLogger.log({
        eventType: AuditEventType.POLICY_REVOKE,
        secretId: secret.id,
        ...callerColumns(caller),
        detail: {
          policy: "connection",
          ...(deleted ? {} : { deleted: false }),
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });
      return deleted;
    });
  }

  // ---------------------------------------------------------------------------
  // OAuth
  // ---------------------------------------------------------------------------

  /**
   * Create an OAuth secret with provider configuration.
   * Status is PENDING until completeOAuthFlow is called.
   *
   * A name collision with an existing PENDING OAuth secret resumes it: the
   * aborted flow's provider row is replaced wholesale with the fresh config
   * and the same secretId proceeds — so re-running `oauth connect` after a
   * cancelled/failed flow works. ACTIVE or non-OAuth collisions stay
   * DUPLICATE_SECRET. A revoke that commits behind the collision frees the
   * name, so the creation runs once more: a new secret, or what it throws.
   *
   * On the fresh path `caller` is asked whether it still holds and is
   * attribution besides, exactly as on `createSecret`: `create` is not
   * grantable per secret, so token scope governs it — but without the caller a token-bearing connect wrote
   * NULL-principal rows, which is the documented marker for the *trusted local
   * path*, so a REST/MCP/CLI-token connect was indistinguishable from a
   * local one in the trail. The resume is gated: a
   * token caller resumes a PENDING secret only holding `rotate` (or `admin`) on
   * it, or as an admin-scoped user token; a refused resume answers
   * `DUPLICATE_SECRET`, as an ACTIVE collision does, and writes the policy
   * helper's one failed `oauth.authorize` row. `oauth.authorize` is this
   * operation's own row and carries the attribution on both paths; every other
   * refusal is audited as a failed `oauth.authorize`, like `refreshOAuthToken`
   * audits its own.
   *
   * `flowMark` names this start, opaque and no secret: `completeOAuthFlow`
   * takes it back, since a resume keeps the `secretId` and replaces the
   * provider configuration the flow's tokens belong to.
   *
   * `pq_key_exchange: true` in the configuration goes into the secret's
   * injection policy, in the transaction that creates the secret or resumes
   * it, and not into the provider's row. `pqKeyExchange` is the requirement in
   * force, a stored one that a resume did not ask for included: a flow's own
   * requests are under it where this answer or the configuration holds it.
   */
  async createOAuthSecret(
    name: string,
    providerConfig: OAuthProviderConfig,
    project?: string,
    caller?: CallerContext,
  ): Promise<OAuthSecretStart> {
    try {
      const s = this.assertUnlocked();
      let secretId: string | undefined;
      let denialAudited = false;
      try {
        return await this.doCreateOAuthSecret(
          s,
          name,
          providerConfig,
          (id) => (secretId = id),
          () => (denialAudited = true),
          project,
          caller,
        );
      } catch (err) {
        if (!denialAudited) {
          this.auditDenied(
            s,
            AuditEventType.OAUTH_AUTHORIZE,
            err,
            { name, provider: providerConfig.provider, grant_type: providerConfig.grant_type },
            secretId,
            caller,
          );
        }
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the OAuth setup failed unexpectedly`);
    }
  }

  private async doCreateOAuthSecret(
    s: UnlockedState,
    name: string,
    providerConfig: OAuthProviderConfig,
    onResolved: (secretId: string | undefined) => void,
    onDenialAudited: () => void,
    project?: string,
    caller?: CallerContext,
  ): Promise<OAuthSecretStart> {
    // On the fresh path the base row, OAuth row, the `oauth.authorize` row and
    // the policy a requirement is written into commit together — a crash cannot
    // leave a PENDING secret without its provider row, nor one whose refreshes
    // would not know the requirement; on the resume path the base row already
    // exists, and the old OAuth row's delete, its replacement, the
    // `oauth.authorize` row and that policy commit together. Runs inside the
    // caller's transaction: `createSecret`'s own on the fresh path, the replace
    // transaction on the resume path.
    const commitOAuthRow = (
      secretId: string,
      handle: string,
      resumed: boolean,
    ): Omit<OAuthSecretStart, "handle"> => {
      const clientIdEnc = encryptText(
        s.kek,
        providerConfig.client_id,
        AAD_OAUTH_CLIENT_ID(secretId),
      );

      let clientSecretEnc: { ciphertext: Uint8Array; iv: Uint8Array; tag: Uint8Array } | null =
        null;
      if (providerConfig.client_secret) {
        clientSecretEnc = encryptText(
          s.kek,
          providerConfig.client_secret,
          AAD_OAUTH_CLIENT_SECRET(secretId),
        );
      }

      s.store.insertOAuthToken({
        secret_id: secretId,
        provider: providerConfig.provider,
        grant_type: providerConfig.grant_type,
        token_endpoint: providerConfig.token_endpoint,
        auth_endpoint: providerConfig.auth_endpoint ?? null,
        client_id_encrypted: clientIdEnc.ciphertext,
        client_id_iv: clientIdEnc.iv,
        client_id_tag: clientIdEnc.tag,
        client_secret_encrypted: clientSecretEnc?.ciphertext ?? null,
        client_secret_iv: clientSecretEnc?.iv ?? null,
        client_secret_tag: clientSecretEnc?.tag ?? null,
        scopes: providerConfig.scopes ? JSON.stringify(providerConfig.scopes) : null,
        refresh_token_encrypted: null,
        refresh_token_iv: null,
        refresh_token_tag: null,
        access_token_encrypted: null,
        access_token_iv: null,
        access_token_tag: null,
        access_token_expires_at: null,
        redirect_uri: providerConfig.redirect_uri ?? null,
        pkce_method: providerConfig.pkce_method ?? "S256",
        token_endpoint_auth_method:
          providerConfig.token_endpoint_auth_method ?? "client_secret_post",
      });

      s.auditLogger.log({
        eventType: AuditEventType.OAUTH_AUTHORIZE,
        secretId,
        ...callerColumns(caller),
        detail: {
          handle,
          provider: providerConfig.provider,
          grant_type: providerConfig.grant_type,
          ...(resumed ? { resumed: true } : {}),
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });
      return {
        secretId,
        flowMark: flowMarkOf(clientIdEnc.iv),
        pqKeyExchange: this.withPqKeyExchange(s, secretId, providerConfig.pq_key_exchange, caller),
      };
    };

    const create = async (): Promise<OAuthSecretStart> => {
      let created = { secretId: "", flowMark: "", pqKeyExchange: false };
      const result = await s.secretManager.createSecret(
        { name, type: SecretType.OAUTH_TOKEN, project },
        (response, id) => {
          created = commitOAuthRow(id, response.handle, false);
        },
        () => {
          this.assertCallerHolds(s, caller);
        },
      );
      return { handle: result.handle, ...created };
    };
    this.assertCallerHolds(s, caller);
    try {
      return await create();
    } catch (createErr) {
      if (!(createErr instanceof VaultError) || createErr.code !== ErrorCode.DUPLICATE_SECRET) {
        throw createErr;
      }
      const handle = formatHandle(name, project);
      let existing: Secret | undefined;
      try {
        [existing] = await s.secretManager.findByHandle(handle);
      } catch {
        throw createErr;
      }
      const denied = {
        name,
        provider: providerConfig.provider,
        grant_type: providerConfig.grant_type,
      };
      const flowId = holdsPendingFlow(existing) ? existing?.id : undefined;
      try {
        this.refuseEndedCaller(s, caller, AuditEventType.OAUTH_AUTHORIZE, denied, flowId);
      } catch (endedErr) {
        if (endedErr instanceof VaultError && CALLER_REFUSALS.has(endedErr.code)) onDenialAudited();
        throw endedErr;
      }
      // A handle finds revoked secrets only where no live one holds the name.
      if (existing?.status === SecretStatus.REVOKED) return create();
      if (!existing || !holdsPendingFlow(existing)) throw createErr;

      // Only the resume path has a secret that outlives a rollback, so it is
      // the only one that can attribute a denial row to a secret id. Nothing
      // below yields ahead of a resume's return: the OAuth manager notes its
      // predecessor superseded in the microtask drain that return settles in
      // and drops it in silence. An `await` added there would let that flow
      // reach `completeOAuthFlow` first, which refuses its mark, but as a
      // failed flow with a row.
      const existingId = existing.id;
      onResolved(existingId);
      try {
        this.checkResolvedCallerPolicy(
          s,
          existingId,
          caller,
          "rotate",
          AuditEventType.OAUTH_AUTHORIZE,
          denied,
          handle,
        );
      } catch (gateErr) {
        if (
          gateErr instanceof VaultError &&
          (gateErr.code === ErrorCode.ACCESS_DENIED || gateErr.code === ErrorCode.SECRET_NOT_FOUND)
        ) {
          onDenialAudited();
          throw createErr;
        }
        throw gateErr;
      }
      const restarted = s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        // Another process can commit a completion or a revoke since the test above.
        const found = s.store.getSecret(existingId);
        if (found?.status === SecretStatus.REVOKED) return "revoked";
        if (!holdsPendingFlow(found)) throw createErr;
        s.store.deleteOAuthToken(existingId);
        return commitOAuthRow(existingId, handle, true);
      });
      if (restarted !== "revoked") return { handle, ...restarted };
      onResolved(undefined);
      return create();
    }
  }

  /**
   * Whether the secret still holds the start that `flowMark` names, asked by a
   * running flow ahead of a request that carries its client secret and while it
   * waits. Synchronous, so that no turn comes between the answer and the
   * request. A refusal is the completion's, with the completion's one failed
   * `oauth.callback` row; a pass writes none, since it is a step of the request
   * or the completion that follows. Neither slides the session: a flow that
   * waits is no use of the vault.
   *
   * An error that is no refusal leaves no row. A flow that waits asks again,
   * and a row an ask would fill the trail behind a flow that can still
   * complete. Ahead of a request such an error ends the flow, which nothing
   * then records: an accepted limit.
   */
  assertFlowPending(secretId: string, flowMark: string): void {
    try {
      const s = this.assertUnlockedWithoutSlide();
      try {
        assertHoldsStart(s.store, secretId, flowMark);
      } catch (err) {
        if (err instanceof VaultError) this.auditRefusedFlow(s, secretId, err);
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the OAuth flow check failed unexpectedly`);
    }
  }

  /**
   * Complete an OAuth flow: encrypt and store tokens, transition secret to ACTIVE.
   * Completes only a PENDING secret — a REVOKED one is refused `SECRET_REVOKED`,
   * an ACTIVE or EXPIRED one `OAUTH_FLOW_FAILED`; every refusal is one failed
   * `oauth.callback` row. The secret and the flow's row are judged again inside
   * the transaction, which sets the one active and fills the other: another
   * process can commit a revoke or a completion between those reads and the
   * write lock.
   * `flowMark` is what `createOAuthSecret` answered to the start that these
   * tokens belong to. It is held against the row inside the transaction alone,
   * where no restart can come between the comparison and the write: once a flow
   * was restarted, by whomever, a completion of the start before it is
   * `OAUTH_FLOW_FAILED` and stores nothing.
   * Synchronous from entry through the transaction — no `await` precedes the
   * store write — so the manager's supersede check immediately before this call
   * cannot be split from the write; an `await` added above the transaction
   * would make a flow superseded in it a failed one with a row (pinned in
   * vault-engine-oauth.test.ts).
   */
  async completeOAuthFlow(
    secretId: string,
    accessToken: string,
    refreshToken: string | undefined,
    expiresAt: number | undefined,
    flowMark: string,
  ): Promise<void> {
    try {
      const s = this.assertUnlocked();
      try {
        this.doCompleteOAuthFlow(s, secretId, accessToken, refreshToken, expiresAt, flowMark);
      } catch (err) {
        this.auditRefusedFlow(s, secretId, err);
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the OAuth completion failed unexpectedly`);
    }
  }

  private auditRefusedFlow(
    s: UnlockedState,
    secretId: string,
    err: unknown,
    position: { action?: string } = {},
  ): void {
    const status = s.store.getSecret(secretId)?.status;
    this.auditDenied(
      s,
      AuditEventType.OAUTH_CALLBACK,
      err,
      { ...(status === undefined ? {} : { status }), ...position },
      secretId,
    );
  }

  private doCompleteOAuthFlow(
    s: UnlockedState,
    secretId: string,
    accessToken: string,
    refreshToken: string | undefined,
    expiresAt: number | undefined,
    flowMark: string,
  ): void {
    pendingFlowRow(s.store, secretId);
    assertExpiresAt(expiresAt);

    // Encrypt access token with KEK
    const accessTokenEnc = encryptText(s.kek, accessToken, AAD_OAUTH_ACCESS_TOKEN(secretId));

    const accessUpdate = {
      access_token_encrypted: accessTokenEnc.ciphertext,
      access_token_iv: accessTokenEnc.iv,
      access_token_tag: accessTokenEnc.tag,
      access_token_expires_at: expiresAt ?? null,
    };

    let tokenUpdate: Parameters<typeof s.store.updateOAuthToken>[1] = accessUpdate;
    if (refreshToken) {
      const refreshTokenEnc = encryptText(s.kek, refreshToken, AAD_OAUTH_REFRESH_TOKEN(secretId));
      tokenUpdate = {
        ...accessUpdate,
        refresh_token_encrypted: refreshTokenEnc.ciphertext,
        refresh_token_iv: refreshTokenEnc.iv,
        refresh_token_tag: refreshTokenEnc.tag,
      };
    }

    // Token write, ACTIVE transition and audit row in one transaction —
    // previously a crash between them could leave tokens on a PENDING secret.
    s.store.transaction(() => {
      assertHoldsStart(s.store, secretId, flowMark);
      s.store.updateOAuthToken(secretId, tokenUpdate);

      s.store.updateSecret(secretId, {
        status: SecretStatus.ACTIVE,
        updated_at: Date.now(),
      });

      s.auditLogger.log({
        eventType: AuditEventType.OAUTH_CALLBACK,
        secretId,
        detail: { has_refresh_token: !!refreshToken, expires_at: expiresAt ?? null },
        sessionId: this.sessionId ?? undefined,
        success: true,
      });
    });
  }

  /**
   * The token-endpoint client authentication a stored OAuth row prescribes.
   * The column is checked at the table, so anything but the two methods
   * is corruption, not a degradation target: silently POSTing the client
   * secret to a provider that expects something else is a credential
   * disclosure, so it fails closed.
   */
  private storedAuthMethod(
    row: OAuthTokenRow,
    values: readonly string[],
  ): "client_secret_post" | "client_secret_basic" {
    const method = row.token_endpoint_auth_method;
    if (method === "client_secret_post" || method === "client_secret_basic") return method;
    throw VaultError.vaultCorrupted(
      vaultText`unknown token_endpoint_auth_method "${outside(String(method), values)}"`,
    );
  }

  /**
   * Refresh an OAuth token: decrypt refresh_token, call token endpoint, encrypt new tokens.
   * The secret's status is read first: an EXPIRED or REVOKED secret is refused
   * before any token is decrypted, and a PENDING one keeps `OAUTH_REFRESH_FAILED`.
   * A `client_credentials` secret re-runs the client-credentials exchange with
   * its stored client instead. A secret revoked during the token-endpoint round
   * trip is refused at the write, which stores nothing.
   * Returns the new access_token expiry timestamp
   * (or null where the answer holds no `expires_in` that `answerSeconds` reads).
   *
   * Concurrent callers for the same secret coalesce onto one in-flight refresh:
   * the refresh_token must be POSTed exactly once — providers with refresh-token
   * rotation treat a replay as theft and revoke the whole token family.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  async refreshOAuthToken(
    secretId: string,
    caller?: CallerContext,
    handle?: string,
  ): Promise<number | null> {
    try {
      const s = this.assertUnlocked();
      // Deny before joining an in-flight refresh: a denied caller must neither
      // trigger a refresh_token POST nor await another principal's result.
      const denied = { action: "refresh" };
      this.judgeCaller(s, secretId, caller, "rotate", AuditEventType.OAUTH_REFRESH, denied, handle);
      return await this.joinOrStartRefresh(secretId, caller);
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the token refresh failed unexpectedly`);
    }
  }

  /**
   * The in-flight join behind refreshOAuthToken, without its policy check —
   * the auto-refresh inside a use joins here so its row names the using
   * principal while a use-scoped caller still refreshes.
   */
  private async joinOrStartRefresh(
    secretId: string,
    caller?: CallerContext,
    s?: UnlockedState,
  ): Promise<number | null> {
    const existing = this.oauthRefreshInFlight.get(secretId);
    if (existing) return existing;

    const refresh = this.doRefreshOAuthToken(secretId, caller, s);
    this.oauthRefreshInFlight.set(secretId, refresh);
    try {
      return await refresh;
    } finally {
      if (this.oauthRefreshInFlight.get(secretId) === refresh) {
        this.oauthRefreshInFlight.delete(secretId);
      }
    }
  }

  private async doRefreshOAuthToken(
    secretId: string,
    caller?: CallerContext,
    s: UnlockedState = this.assertUnlocked(),
  ): Promise<number | null> {
    const tls: RefreshTls = { pqKeyExchange: false, witness: new TlsWitness() };
    try {
      return await this.doRefreshOAuthTokenInner(s, secretId, tls, caller);
    } catch (err) {
      this.auditDenied(
        s,
        AuditEventType.OAUTH_REFRESH,
        err,
        { action: "refresh", ...refreshTlsDetail(tls) },
        secretId,
        caller,
      );
      throw err;
    }
  }

  private async doRefreshOAuthTokenInner(
    s: UnlockedState,
    secretId: string,
    tls: RefreshTls,
    caller?: CallerContext,
  ): Promise<number | null> {
    const oauthRow = s.store.getOAuthToken(secretId);
    if (!oauthRow) throw VaultError.oauthNotConfigured();

    const secret = s.store.getSecret(secretId);
    if (!secret) throw VaultError.secretNotFound();
    const handle = formatHandle(
      decryptName(s.kek, secret.name_encrypted, secret.name_iv, secret.name_tag, secret.id),
      secret.project ?? undefined,
    );
    s.secretManager.assertUsable(secret, handle, {
      pending: () => VaultError.oauthRefreshFailed("No refresh token available"),
    });
    tls.pqKeyExchange = this.loadInjectionPolicy(s, secretId).pq_key_exchange;

    const clientCredentials = oauthRow.grant_type === OAuthGrantType.CLIENT_CREDENTIALS;
    let params: URLSearchParams;
    let refreshToken: string | undefined;
    if (clientCredentials) {
      params = new URLSearchParams({ grant_type: "client_credentials" });
      let scopes: string[] = [];
      if (oauthRow.scopes !== null) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(oauthRow.scopes);
        } catch {
          parsed = undefined;
        }
        if (!Array.isArray(parsed) || !parsed.every((scope) => typeof scope === "string")) {
          throw VaultError.vaultCorrupted("the stored OAuth scopes do not parse");
        }
        scopes = parsed;
      }
      if (scopes.length > 0) {
        params.set(
          "scope",
          scopes.join(oauthScopesSeparator(oauthRow.provider as OAuthProviderPreset)),
        );
      }
    } else {
      if (
        !oauthRow.refresh_token_encrypted ||
        !oauthRow.refresh_token_iv ||
        !oauthRow.refresh_token_tag
      ) {
        throw VaultError.oauthRefreshFailed("No refresh token available");
      }

      // Decrypt refresh token
      refreshToken = decryptText(
        s.kek,
        oauthRow.refresh_token_encrypted,
        oauthRow.refresh_token_iv,
        oauthRow.refresh_token_tag,
        AAD_OAUTH_REFRESH_TOKEN(secretId),
      );
      params = new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken });
    }

    // Decrypt client_id
    const clientId = decryptText(
      s.kek,
      oauthRow.client_id_encrypted,
      oauthRow.client_id_iv,
      oauthRow.client_id_tag,
      AAD_OAUTH_CLIENT_ID(secretId),
    );

    // Decrypt client_secret (optional)
    let clientSecret: string | undefined;
    if (
      oauthRow.client_secret_encrypted &&
      oauthRow.client_secret_iv &&
      oauthRow.client_secret_tag
    ) {
      clientSecret = decryptText(
        s.kek,
        oauthRow.client_secret_encrypted,
        oauthRow.client_secret_iv,
        oauthRow.client_secret_tag,
        AAD_OAUTH_CLIENT_SECRET(secretId),
      );
    }
    const values = [refreshToken, clientSecret].filter(
      (value): value is string => value !== undefined,
    );
    if (clientCredentials && clientSecret === undefined) {
      throw VaultError.oauthRefreshFailed(
        "No client secret stored for the client credentials grant",
      );
    }

    // Validate token endpoint (SSRF protection)
    let endpointHost: string;
    try {
      endpointHost = new URL(oauthRow.token_endpoint).hostname;
    } catch {
      throw new VaultError(
        ErrorCode.URL_INVALID,
        vaultText`the stored token endpoint does not parse`,
      );
    }
    const validated = await validateUrl(oauthRow.token_endpoint, undefined, {
      parts: outside(endpointHost, hostForms(values)),
    });

    // POST to token endpoint. Client authentication follows the stored method; an unknown value is corruption (fail closed).
    const authMethod = this.storedAuthMethod(oauthRow, values);
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    applyTokenEndpointAuth(
      { client_id: clientId, client_secret: clientSecret, token_endpoint_auth_method: authMethod },
      params,
      headers,
    );

    let answer: PinnedAnswer;
    try {
      answer = await pinnedPost(validated, { headers, body: params.toString() }, 30_000, tls);
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.oauthRefreshFailed(unreachedEndpoint("token endpoint", err));
    }

    if (answer.status >= 300 && answer.status < 400) {
      throw VaultError.oauthRefreshFailed(vaultText`the token endpoint answered with a redirect`);
    }
    if (answer.status < 200 || answer.status > 299) {
      throw VaultError.oauthRefreshFailed(`Token endpoint returned HTTP ${answer.status}`);
    }

    const tokenResponse = answerObject(answer.text);
    if (tokenResponse === undefined) {
      throw VaultError.oauthRefreshFailed("Invalid JSON response from token endpoint");
    }

    if (!tokenResponse.access_token) {
      throw VaultError.oauthRefreshFailed("No access_token in response");
    }
    if (typeof tokenResponse.access_token !== "string") {
      throw VaultError.oauthRefreshFailed("the token endpoint's answer holds no usable token");
    }

    // Encrypt new access token
    const newAccessTokenEnc = encryptText(
      s.kek,
      tokenResponse.access_token,
      AAD_OAUTH_ACCESS_TOKEN(secretId),
    );

    const expiresIn = answerSeconds(tokenResponse.expires_in);
    const newExpiresAt = expiresIn === undefined ? null : Date.now() + expiresIn * 1000;

    const accessUpdate = {
      access_token_encrypted: newAccessTokenEnc.ciphertext,
      access_token_iv: newAccessTokenEnc.iv,
      access_token_tag: newAccessTokenEnc.tag,
      access_token_expires_at: newExpiresAt,
    };

    let tokenUpdate: Parameters<typeof s.store.updateOAuthToken>[1] = accessUpdate;
    if (tokenResponse.refresh_token) {
      if (typeof tokenResponse.refresh_token !== "string") {
        throw VaultError.oauthRefreshFailed("the token endpoint's answer holds no usable token");
      }
      const newRefreshEnc = encryptText(
        s.kek,
        tokenResponse.refresh_token,
        AAD_OAUTH_REFRESH_TOKEN(secretId),
      );
      tokenUpdate = {
        ...accessUpdate,
        refresh_token_encrypted: newRefreshEnc.ciphertext,
        refresh_token_iv: newRefreshEnc.iv,
        refresh_token_tag: newRefreshEnc.tag,
      };
    }

    // Rotated tokens and their audit row commit together: a possibly
    // rotated-away refresh_token is never stored unaudited. The caller is not asked again here:
    // a refusal would lose the refresh_token the provider has rotated.
    s.store.transaction(() => {
      if (s.store.getSecret(secretId)?.status === SecretStatus.REVOKED) {
        throw VaultError.secretRevoked(handle);
      }
      s.store.updateOAuthToken(secretId, tokenUpdate);

      s.store.updateSecret(secretId, { updated_at: Date.now() });

      s.auditLogger.log({
        eventType: AuditEventType.OAUTH_REFRESH,
        secretId,
        ...callerColumns(caller),
        detail: {
          new_expires_at: newExpiresAt,
          ...refreshTlsDetail(tls),
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
        success: true,
      });
    });

    return newExpiresAt;
  }

  /**
   * Get OAuth token status without decrypting sensitive fields.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  getOAuthTokenStatus(secretId: string, caller?: CallerContext, handle?: string): OAuthTokenStatus {
    const s = this.assertUnlocked();
    const detail = { config: "oauth_status" };
    this.judgeCaller(s, secretId, caller, "read", AuditEventType.SECRET_READ, detail, handle);

    const oauthRow = s.store.getOAuthToken(secretId);
    if (!oauthRow) {
      this.refuseAudited(
        s,
        AuditEventType.SECRET_READ,
        VaultError.oauthNotConfigured(),
        { config: "oauth_status" },
        caller,
        { secretId },
      );
    }

    const secret = s.store.getSecret(secretId);

    const status: OAuthTokenStatus = {
      secret_id: secretId,
      provider: oauthRow.provider as OAuthProviderPreset,
      has_access_token: oauthRow.access_token_encrypted !== null,
      access_token_expires_at: oauthRow.access_token_expires_at,
      has_refresh_token: oauthRow.refresh_token_encrypted !== null,
      last_refreshed_at: secret?.updated_at ?? null,
      refresh_status: computeOAuthRefreshStatus(oauthRow),
      token_endpoint_auth_method: this.storedAuthMethod(oauthRow, []),
    };
    this.auditConfigRead(s, secretId, caller, { config: "oauth_status" });
    return status;
  }

  /**
   * Get the decrypted OAuth access token for injection (private — the
   * comment-enforced "only caller is useSecret" is now the
   * type's). Auto-refreshes if expired or within 60s of expiry. NEVER return
   * this to the LLM — only use within the injection pipeline. `handle` is the
   * one the caller already resolved (`useSecret` holds it); without it the
   * handle is rebuilt from the secret's own name, so a lazy expiry here writes
   * the same `secret.expire { handle }` row and queues the same downstream
   * terminate as every other lazy-expiry path. Where `read` is given, it takes
   * the secret's row and the token row the answer was read from.
   */
  private async getOAuthAccessToken(
    secretId: string,
    handle?: string,
    caller?: CallerContext,
    s: UnlockedState = this.assertUnlocked(),
    read?: StateRows,
  ): Promise<string> {
    // No denial row here: the callers are `useSecret` and `resolveForProxy`,
    // whose own catch writes the attributed `secret.use` refusal — a second,
    // unattributed `secret.read` row would double-count one refused use.
    const secret = s.store.getSecret(secretId);
    if (!secret) throw VaultError.secretNotFound();
    if (secret.type !== SecretType.OAUTH_TOKEN) {
      throw VaultError.oauthNotConfigured();
    }

    const forHandle =
      handle ??
      formatHandle(
        decryptName(s.kek, secret.name_encrypted, secret.name_iv, secret.name_tag, secret.id),
        secret.project ?? undefined,
      );
    // The one status ladder: the lazy EXPIRED transition writes its row
    // and ends the live downstream child in the same place every other value
    // path does, and the PENDING error stays this method's own.
    s.secretManager.assertUsable(secret, forHandle, {
      pending: () => VaultError.oauthNotConfigured("OAuth flow not completed"),
    });

    const oauthRow = s.store.getOAuthToken(secretId);
    if (!oauthRow) throw VaultError.oauthNotConfigured();
    if (read !== undefined) Object.assign(read, { secret, token: oauthRow });

    // Auto-refresh if expired or within 60s of expiry
    const AUTO_REFRESH_BUFFER_MS = 60_000;
    if (
      oauthRow.access_token_expires_at !== null &&
      oauthRow.access_token_expires_at <= Date.now() + AUTO_REFRESH_BUFFER_MS
    ) {
      if (
        oauthRow.refresh_token_encrypted ||
        oauthRow.grant_type === OAuthGrantType.CLIENT_CREDENTIALS
      ) {
        try {
          await this.joinOrStartRefresh(secretId, caller, s);
          const refreshed = s.store.getOAuthToken(secretId);
          if (
            refreshed?.access_token_encrypted &&
            refreshed.access_token_iv &&
            refreshed.access_token_tag
          ) {
            if (read !== undefined) read.token = refreshed;
            return decryptText(
              s.kek,
              refreshed.access_token_encrypted,
              refreshed.access_token_iv,
              refreshed.access_token_tag,
              AAD_OAUTH_ACCESS_TOKEN(secretId),
            );
          }
        } catch (err) {
          if (
            err instanceof VaultError &&
            (err.code === ErrorCode.SECRET_REVOKED ||
              err.code === ErrorCode.SECRET_EXPIRED ||
              err.code === ErrorCode.VAULT_LOCKED)
          ) {
            throw err;
          }
          const current = s.store.getSecret(secretId);
          if (!current) throw VaultError.secretNotFound();
          s.secretManager.assertUsable(current, forHandle, {
            pending: () => VaultError.oauthNotConfigured("OAuth flow not completed"),
          });
          if (oauthRow.access_token_expires_at <= Date.now()) {
            throw isRecordedRefusal(err) ? err : VaultError.oauthRefreshFailed("Refresh failed");
          }
          // Token not yet expired — fall through to return current token
        }
      } else if (oauthRow.access_token_expires_at <= Date.now()) {
        throw VaultError.oauthRefreshFailed("Access token expired and no refresh token available");
      }
    }

    if (
      !oauthRow.access_token_encrypted ||
      !oauthRow.access_token_iv ||
      !oauthRow.access_token_tag
    ) {
      throw VaultError.oauthNotConfigured("No access token stored");
    }

    return decryptText(
      s.kek,
      oauthRow.access_token_encrypted,
      oauthRow.access_token_iv,
      oauthRow.access_token_tag,
      AAD_OAUTH_ACCESS_TOKEN(secretId),
    );
  }

  /**
   * Get OAuth tokens expiring within the given time window.
   */
  getExpiringOAuthTokens(withinMs: number): OAuthTokenRow[] {
    const s = this.assertUnlocked();
    return s.store.getExpiringOAuthTokens(withinMs);
  }

  /**
   * Metadata-only projection of the expiring OAuth rows: the row shape
   * carries the encrypted client/token columns, so no interface outside core
   * may see it — health surfaces get handle/name/project plus the derived
   * refresh state and nothing else.
   *
   * Policy-filtered like `listSecrets` and silent per secret for the same
   * reason: a gated secret must not be recoverable from an expiry census; the
   * read's one `vault.read` row counts what it withheld. An absent caller is
   * the trusted local path.
   */
  getExpiringOAuthTokenStatuses(
    withinMs: number,
    caller?: CallerContext,
  ): ExpiringOAuthTokenInfo[] {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "expiring_oauth" });
    // The metadata join is built only once a row needs it: `secretInfoById`
    // KEK-decrypts every secret name in the vault, and a health census with
    // nothing expiring is the common case.
    const rows = s.store.getExpiringOAuthTokens(withinMs);
    const infoById =
      rows.length === 0 ? new Map<string, SecretInfo>() : this.secretInfoById(s, caller);
    const out: ExpiringOAuthTokenInfo[] = [];
    let withheld = 0;
    for (const row of rows) {
      const info = infoById.get(row.secret_id);
      if (!info) {
        withheld++;
        continue;
      }
      out.push({
        handle: info.handle,
        name: info.name,
        project: info.project,
        provider: row.provider as OAuthProviderPreset,
        access_token_expires_at: row.access_token_expires_at,
        has_refresh_token: row.refresh_token_encrypted !== null,
        refresh_status: computeOAuthRefreshStatus(row),
      });
    }

    this.auditVaultRead(s, caller, { operation: "expiring_oauth", count: out.length, withheld });
    return out;
  }

  // ---------------------------------------------------------------------------
  // Certificates
  // ---------------------------------------------------------------------------

  /**
   * What an ACME issuance asks ahead of its first request to the CA, since a
   * refusal of the import behind it loses an issued certificate: what the import
   * will refuse of these three, in its order and its words. The import tests them
   * again in its own transaction, so a name taken during the order still loses
   * the certificate.
   *
   * A refusal leaves one failed `cert.issue` row, `action: "acme_issue"`. Where
   * it passes, its read's `vault.read` row is the trail's only mark that an
   * issuance began; one that cannot be written withholds the pass.
   *
   * `caller` is the import's: asked whether it still holds, first and again
   * behind the name's derivation, and attribution besides.
   */
  async assertCertificateImportable(
    options: { name: string; project?: string; renewBeforeDays?: number },
    caller?: CallerContext,
  ): Promise<void> {
    try {
      const s = this.assertUnlocked();
      const { name, project, renewBeforeDays } = options;
      const action = "acme_issue";
      try {
        this.assertCallerHolds(s, caller);
        assertRenewBeforeDays(renewBeforeDays);
        formatHandle(name, project);
        const taken = await s.secretManager.hasActiveSecret(name, project);
        this.assertCallerHolds(s, caller);
        if (taken) throw VaultError.duplicateSecret(name);
      } catch (err) {
        this.auditDenied(s, AuditEventType.CERT_ISSUE, err, { name, action }, undefined, caller);
        throw err;
      }
      this.auditVaultRead(s, caller, { operation: action, found: false });
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the certificate issuance check failed unexpectedly`);
    }
  }

  /**
   * Import a certificate: the private key is stored KEK-encrypted, the public
   * material (cert/chain/CSR) verbatim. With a certificate the key/cert pair is
   * verified before anything is written and the parsed notAfter becomes the
   * secret's expiry, so the ordinary expiry machinery covers certificates too;
   * a CSR-only import (ACME order placed, not yet issued) stays PENDING with no
   * expiry until the issued certificate arrives.
   *
   * Every refusal is audited as a failed `cert.issue`, like `refreshOAuthToken`
   * audits its own: the pre-write validation is where a mismatched pair or an
   * unparseable PEM is caught, and those attempts are exactly what a trail
   * needs to show. The secret, its certificate row and both success rows commit
   * in one transaction, so a refusal leaves no secret and its row names none.
   *
   * `caller` is asked whether it still holds and is attribution besides, exactly
   * as on `createSecret`: `create` is not grantable per secret (there is no
   * secret to carry the row yet), so token scope governs it — but without the caller a token-bearing import
   * wrote NULL-principal rows, which is the documented marker for the *trusted
   * local path*, so a REST/MCP/CLI-token import was indistinguishable from
   * a local one in the trail.
   */
  async importCertificate(
    name: string,
    privateKeyPem: string,
    opts?: ImportCertificateOptions,
    project?: string,
    caller?: CallerContext,
  ): Promise<{ handle: string; secretId: string }> {
    try {
      const s = this.assertUnlocked();
      try {
        this.assertCallerHolds(s, caller);
        return await this.doImportCertificate(s, name, privateKeyPem, opts, project, caller);
      } catch (err) {
        this.auditDenied(
          s,
          AuditEventType.CERT_ISSUE,
          err,
          { name, action: "import_certificate" },
          undefined,
          caller,
        );
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the certificate import failed unexpectedly`);
    }
  }

  private async doImportCertificate(
    s: UnlockedState,
    name: string,
    privateKeyPem: string,
    opts?: ImportCertificateOptions,
    project?: string,
    caller?: CallerContext,
    extra?: {
      action: string;
      detail?: Record<string, unknown>;
      onCommit?: (secretId: string) => undefined;
    },
  ): Promise<{ handle: string; secretId: string }> {
    const o = opts ?? {};

    assertRenewBeforeDays(o.renewBeforeDays);

    if (o.autoRenew === true && o.acmeIssued !== true) {
      throw VaultError.invalidInput(
        "auto_renew requires an ACME-issued certificate (harpoc cert issue)",
      );
    }

    if (o.acmeAccountJson !== undefined && o.acmeIssued !== true) {
      throw VaultError.invalidInput("acmeAccountJson requires acmeIssued (an ACME issuance)");
    }

    if (o.pqKeyExchange && o.acmeIssued !== true) {
      throw VaultError.invalidInput("pqKeyExchange requires acmeIssued (an ACME issuance)");
    }

    if (o.certificatePem !== undefined && o.acmeIssued !== true) {
      assertCertificatePemFits(o.certificatePem);
    }
    const { key: keyObj, descriptor } = namedKeyOf(privateKeyPem, givenKeyUnread);

    const csrPem = o.csrPem ?? null;
    let subject: string;
    let issuer: string | null = null;
    let serial: string | null = null;
    let notBefore: number | null = null;
    let notAfter: number | null = null;

    if (o.certificatePem) {
      let cert: X509Certificate;
      try {
        cert = new X509Certificate(o.certificatePem);
      } catch {
        throw VaultError.certInvalid("certificate PEM is not parseable");
      }
      if (!cert.checkPrivateKey(keyObj)) throw VaultError.certPrivateKeyMismatch();
      subject = certificateSubjectOf(cert);
      issuer = cert.issuer;
      serial = cert.serialNumber;
      notBefore = new Date(cert.validFrom).getTime();
      notAfter = new Date(cert.validTo).getTime();
    } else if (csrPem && o.subject) {
      subject = o.subject;
    } else {
      throw VaultError.certInvalid("either certificatePem or csrPem+subject is required");
    }
    if (csrPem !== null) assertRequestOfKey(csrPem, keyObj);

    // The secret and its secret.create row, the certificate row with the ACME
    // account an issuance carries, the ACTIVE transition, the cert.issue row and
    // the policy a requirement is written into commit in createSecret's one
    // transaction, with no wait between them: a seal or a failed write leaves no
    // PENDING secret without its certificate, and no certificate whose renewals
    // would not know the requirement.
    let secretId = "";
    const { handle } = await s.secretManager.createSecret(
      {
        name,
        type: SecretType.CERTIFICATE,
        project,
        expiresAt: notAfter ?? undefined,
      },
      (result, id) => {
        secretId = id;
        s.auditLogger.log({
          eventType: AuditEventType.SECRET_CREATE,
          secretId: id,
          ...callerColumns(caller),
          detail: {
            handle: result.handle,
            status: result.status,
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });

        const keyEnc = encryptText(s.kek, privateKeyPem, AAD_CERT_PRIVATE_KEY(id));
        const accountEnc =
          o.acmeAccountJson === undefined
            ? null
            : encryptText(s.kek, o.acmeAccountJson, AAD_CERT_ACME_ACCOUNT(id));

        s.store.insertCertificate({
          secret_id: id,
          subject,
          issuer,
          serial_number: serial,
          not_before: notBefore,
          not_after: notAfter,
          private_key_encrypted: keyEnc.ciphertext,
          private_key_iv: keyEnc.iv,
          private_key_tag: keyEnc.tag,
          certificate_pem: o.certificatePem ?? null,
          chain_pem: o.chainPem ?? null,
          csr_pem: csrPem,
          auto_renew: o.autoRenew ?? false,
          renew_before_days: o.renewBeforeDays ?? 30,
          acme_account_encrypted: accountEnc?.ciphertext ?? null,
          acme_account_iv: accountEnc?.iv ?? null,
          acme_account_tag: accountEnc?.tag ?? null,
        });
        extra?.onCommit?.(id);
        if (o.certificatePem) {
          s.store.updateSecret(id, { status: SecretStatus.ACTIVE, updated_at: Date.now() });
        }
        s.auditLogger.log({
          eventType: AuditEventType.CERT_ISSUE,
          secretId: id,
          ...callerColumns(caller),
          detail: {
            handle: result.handle,
            action: extra?.action ?? "import_certificate",
            subject,
            not_after: notAfter,
            key_algorithm: keyAlgorithmLabel(descriptor),
            acme: o.acmeIssued === true,
            acme_account: accountEnc !== null,
            ...extra?.detail,
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });
        this.withPqKeyExchange(s, id, o.pqKeyExchange, caller);
      },
      () => {
        this.assertCallerHolds(s, caller);
      },
    );

    return { handle, secretId };
  }

  /**
   * What a renewal and a re-key ask ahead of their first request to the CA,
   * since a refusal of the update behind it loses an issued certificate: what
   * `updateCertificate` refuses, in its order, and `read` right behind `rotate`,
   * which both need and without which no key is read. A plain renewal reads the
   * stored key too, as the update does: caller-less, with that read's own row,
   * the only one where the check passes.
   *
   * An expired secret passes, since a renewal is what ends its expiry; nothing
   * here stamps it. Without a caller everything but the grants binds.
   *
   * Its failed row is `cert.renew` with `action: "acme_renew"`. The update keeps
   * every test and its own action, so that a failed `update_certificate` row
   * behind an order says: issued at the CA, not stored.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  async assertCertificateUpdatable(
    secretId: string,
    options: { rekey?: boolean },
    caller?: CallerContext,
    handle?: string,
  ): Promise<void> {
    try {
      const s = this.assertUnlocked();
      const rekey = options.rekey === true;
      const eventType = AuditEventType.CERT_RENEW;
      const detail = { action: "acme_renew", ...(rekey ? { rekey } : {}) };
      for (const permission of ["rotate", "read"] as const) {
        this.judgeCaller(s, secretId, caller, permission, eventType, detail, handle);
      }

      try {
        updatableCertificate(s.store, secretId);
        if (!rekey) namedKeyOf(await this.readCertificatePrivateKey(s, secretId), storedKeyUnread);
      } catch (err) {
        this.auditDenied(s, eventType, err, detail, secretId, caller);
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the certificate renewal check failed unexpectedly`);
    }
  }

  /**
   * Attach a newly issued certificate to a secret that already holds the
   * matching private key — the completion half of both flows: a CSR-pending
   * import receiving its first leaf, and a renewal replacing an existing one.
   * The new leaf is verified against the stored key before anything is
   * written, so a certificate issued for someone else's key cannot land on
   * this row. The secret's `expires_at` follows the new `not_after`, keeping
   * renewed certificates inside the ordinary expiry machinery.
   *
   * `opts.rekey` alone supplies a key: with its request and its ACME account
   * it replaces what the record held, the leaf and the request are verified
   * against it instead, and the chain is the new answer's or none. A
   * `cert.renew` whatever `opts.renewed` says.
   *
   * Every update holds the stored key once more inside its transaction: one
   * that began before a re-key committed, here or in another process, is
   * refused instead of leaving a leaf of the old key beside the new one.
   *
   * A revoked secret is not revivable — renewal completion must not resurrect
   * a credential an administrator retired, so the status is read again in that
   * transaction too: it sets the secret active.
   *
   * The secret of a Harpoc CA, which its `proxy_ca` or `proxy_ca_classical` row names, takes no
   * update of any kind, and is refused before the stored key is read: a holder of `rotate` could
   * give the CA a chain of his own. `createProxyCa` alone replaces a CA. A secret's CA row is
   * written with the secret, so one test ahead of the transaction holds.
   *
   * Gated like its OAuth counterpart `refreshOAuthToken`: replacing the
   * material a secret presents is a `rotate`-class change, refused before the
   * stored key is touched. The internal key read stays caller-less on purpose
   * — the engine reads it to verify the pair, the caller never sees it. Every
   * refusal below the gate is audited as a failed row of the same event, so a
   * rejected renewal is as visible as an accepted one.
   *
   * `opts.handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   *
   * It answers the status it stored, from inside its transaction, so that no
   * caller reads it behind the commit: one who holds `rotate` alone, or whose
   * token has ended since, would be told a refusal of a write that stands. The
   * write's own row covers that answer. Beside the certificate he brought, a
   * holder of `rotate` without `read` learns the secret's id, `auto_renew` and
   * the renewal's state.
   */
  async updateCertificate(
    secretId: string,
    certificatePem: string,
    chainPem?: string,
    opts?: { renewed?: boolean; handle?: string; rekey?: CertificateRekey },
    caller?: CallerContext,
  ): Promise<CertificateStatus> {
    try {
      const s = this.assertUnlocked();
      const rekey = opts?.rekey;
      const eventType =
        opts?.renewed === true || rekey !== undefined
          ? AuditEventType.CERT_RENEW
          : AuditEventType.CERT_ISSUE;
      const detail = {
        action: "update_certificate",
        ...(rekey === undefined ? {} : { rekey: true }),
      };
      this.judgeCaller(s, secretId, caller, "rotate", eventType, detail, opts?.handle);

      try {
        return await this.doUpdateCertificate(
          s,
          secretId,
          certificatePem,
          { eventType, detail },
          chainPem,
          rekey,
          caller,
        );
      } catch (err) {
        this.auditDenied(s, eventType, err, detail, secretId, caller);
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the certificate update failed unexpectedly`);
    }
  }

  private async doUpdateCertificate(
    s: UnlockedState,
    secretId: string,
    certificatePem: string,
    audit: { eventType: AuditEventType; detail: Record<string, unknown> },
    chainPem?: string,
    rekey?: CertificateRekey,
    caller?: CallerContext,
  ): Promise<CertificateStatus> {
    const row = updatableCertificate(s.store, secretId);

    // An attach's text is a caller's; a renewal's and a re-key's is a CA's answer.
    if (audit.eventType === AuditEventType.CERT_ISSUE) assertCertificatePemFits(certificatePem);
    let cert: X509Certificate;
    try {
      cert = new X509Certificate(certificatePem);
    } catch {
      throw VaultError.certInvalid("certificate PEM is not parseable");
    }

    const { key, descriptor } =
      rekey === undefined
        ? namedKeyOf(await this.readCertificatePrivateKey(s, secretId), storedKeyUnread)
        : namedKeyOf(rekey.privateKeyPem, givenKeyUnread);
    if (!cert.checkPrivateKey(key)) throw VaultError.certPrivateKeyMismatch();
    if (rekey !== undefined) assertRequestOfKey(rekey.csrPem, key);
    const subject = certificateSubjectOf(cert);
    const notAfter = new Date(cert.validTo).getTime();

    // Certificate row, secret expiry/status and the audit row commit together:
    // a crash between them would leave a secret claiming a validity
    // window its stored certificate does not have. Only a re-key replaces the
    // CSR — renewal reuses it.
    return s.store.transaction(() => {
      this.assertCallerHolds(s, caller);
      if (s.store.getSecret(secretId)?.status === SecretStatus.REVOKED) {
        throw VaultError.secretRevoked();
      }
      const stored = s.store.getCertificate(secretId);
      if (stored === undefined || !holdSameKey(stored, row)) {
        throw VaultError.certPrivateKeyMismatch();
      }
      s.store.updateCertificate(secretId, {
        subject,
        issuer: cert.issuer,
        serial_number: cert.serialNumber,
        not_before: new Date(cert.validFrom).getTime(),
        not_after: notAfter,
        certificate_pem: certificatePem,
        chain_pem: chainPem ?? (rekey === undefined ? stored.chain_pem : null),
        ...(rekey === undefined ? {} : rekeyedColumns(s.kek, secretId, rekey)),
      });
      s.store.updateSecret(secretId, {
        status: SecretStatus.ACTIVE,
        expires_at: notAfter,
        updated_at: Date.now(),
      });
      s.auditLogger.log({
        eventType: audit.eventType,
        secretId,
        ...callerColumns(caller),
        detail: {
          ...audit.detail,
          subject,
          not_after: notAfter,
          ...(audit.eventType === AuditEventType.CERT_ISSUE || rekey !== undefined
            ? { key_algorithm: keyAlgorithmLabel(descriptor) }
            : {}),
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
        success: true,
      });
      return certificateStatusOf(s.store.getCertificate(secretId) as CertificateRow);
    });
  }

  /**
   * Certificate metadata for health checks and UI. The renewal state is derived
   * from the stored validity window against the per-certificate
   * `renew_before_days`, and the key's label and class from the stored
   * certificate or request, so a status read never touches the private key — the
   * `secret.read` gate still applies, because subject/issuer/validity are the
   * metadata a policy-gated caller is being gated on.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  getCertificateStatus(
    secretId: string,
    caller?: CallerContext,
    handle?: string,
  ): CertificateStatus {
    const s = this.assertUnlocked();
    const detail = { config: "certificate_status" };
    this.judgeCaller(s, secretId, caller, "read", AuditEventType.SECRET_READ, detail, handle);

    const row = s.store.getCertificate(secretId);
    if (!row) {
      this.refuseAudited(
        s,
        AuditEventType.SECRET_READ,
        VaultError.certNotConfigured(),
        { config: "certificate_status" },
        caller,
        { secretId },
      );
    }

    const status = certificateStatusOf(row);
    this.auditConfigRead(s, secretId, caller, { config: "certificate_status" });
    return status;
  }

  /**
   * The certificate's public material, stored verbatim: leaf, chain and the
   * pending CSR. A granted read is audited like every other configuration
   * read — the material is public, the fact that a
   * principal read it is not; the private key is `getCertificatePrivateKey`.
   * The `read` gate applies: policy enforcement lives in the engine, so a
   * gated secret cannot have its material read out by an interface that
   * happens to reach this method, and the refusal is audited like every other.
   *
   * `pqKeyExchange` is the injection policy's `pq_key_exchange`, for the
   * renewal or re-key that asks the CA with this material; a policy that does
   * not load refuses the read, since its requirement is then not known.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  getCertificatePem(
    secretId: string,
    caller?: CallerContext,
    handle?: string,
  ): {
    certificatePem: string | null;
    chainPem: string | null;
    csrPem: string | null;
    pqKeyExchange: boolean;
  } {
    const s = this.assertUnlocked();
    const detail = { config: "certificate_pem" };
    this.judgeCaller(s, secretId, caller, "read", AuditEventType.SECRET_READ, detail, handle);

    const row = s.store.getCertificate(secretId);
    if (!row) {
      this.refuseAudited(
        s,
        AuditEventType.SECRET_READ,
        VaultError.certNotConfigured(),
        { config: "certificate_pem" },
        caller,
        { secretId },
      );
    }
    let pqKeyExchange: boolean;
    try {
      pqKeyExchange = this.loadInjectionPolicy(s, secretId).pq_key_exchange;
    } catch (err) {
      this.refuseAudited(
        s,
        AuditEventType.SECRET_READ,
        err,
        { config: "certificate_pem" },
        caller,
        { secretId },
      );
    }
    const pems = {
      certificatePem: row.certificate_pem,
      chainPem: row.chain_pem,
      csrPem: row.csr_pem,
      pqKeyExchange,
    };
    this.auditConfigRead(s, secretId, caller, { config: "certificate_pem" });
    return pems;
  }

  /**
   * The decrypted certificate private key — the legitimate read path for key
   * material a certificate secret keeps out of the generic value accessors
   * (`CERT_VALUE_UNSUPPORTED`). NEVER return this to the LLM. Every successful
   * read writes its own `secret.read` row: `checkResolvedCallerPolicy` audits
   * denials only, so without this the granted reads of the most sensitive
   * field in the vault would be the ones missing from the trail.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  async getCertificatePrivateKey(
    secretId: string,
    caller?: CallerContext,
    handle?: string,
  ): Promise<string> {
    try {
      return await this.readCertificatePrivateKey(this.assertUnlocked(), secretId, caller, handle);
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the certificate read failed unexpectedly`);
    }
  }

  private async readCertificatePrivateKey(
    s: UnlockedState,
    secretId: string,
    caller?: CallerContext,
    handle?: string,
  ): Promise<string> {
    const detail = { config: "certificate_private_key" };
    this.judgeCaller(s, secretId, caller, "read", AuditEventType.SECRET_READ, detail, handle);

    const row = s.store.getCertificate(secretId);
    if (!row) {
      this.refuseAudited(
        s,
        AuditEventType.SECRET_READ,
        VaultError.certNotConfigured(),
        { config: "certificate_private_key" },
        caller,
        { secretId },
      );
    }

    const pem = decryptText(
      s.kek,
      row.private_key_encrypted,
      row.private_key_iv,
      row.private_key_tag,
      AAD_CERT_PRIVATE_KEY(secretId),
    );

    s.auditLogger.log({
      eventType: AuditEventType.SECRET_READ,
      secretId,
      ...callerColumns(caller),
      detail: { config: "certificate_private_key", ...callerInterfaceDetail(caller) },
      sessionId: this.sessionId ?? undefined,
      success: true,
    });

    return pem;
  }

  /**
   * Certificates whose `not_after` falls inside the window — the renewal
   * scheduler's input, mirroring `getExpiringOAuthTokens`. Rows without a
   * certificate (CSR-only) and non-active secrets are excluded by the store.
   *
   * Rows carry encrypted private-key/ACME columns — in-process use only;
   * project to metadata before any REST/MCP serialization.
   */
  getExpiringCertificates(withinDays: number): CertificateRow[] {
    const s = this.assertUnlocked();
    return s.store.getExpiringCertificates(withinDays);
  }

  /**
   * Metadata-only projection of the certificates inside their renewal window —
   * the certificate counterpart of `getExpiringOAuthTokenStatuses`, and
   * policy-filtered the same silent way.
   *
   * There is no window argument: the query casts the scheduler's wide net and
   * each row is then judged against its own window (`renewalWindowMs`), so a
   * census cannot report a certificate as expiring earlier than its owner set.
   */
  getExpiringCertificateStatuses(caller?: CallerContext): ExpiringCertificateInfo[] {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, {
      operation: "expiring_certificates",
    });
    const now = Date.now();
    // Per-row window first: it needs no metadata, and building the join costs a
    // KEK decrypt of every secret name in the vault (see
    // `getExpiringOAuthTokenStatuses`). The wide net routinely returns rows that
    // this filter then drops, so the zero-survivor case is not just the empty
    // vault.
    const rows = s.store
      .getExpiringCertificates(EXPIRING_CERT_QUERY_DAYS)
      .filter((row) => row.not_after !== null && row.not_after <= now + renewalWindowMs(row));
    const infoById =
      rows.length === 0 ? new Map<string, SecretInfo>() : this.secretInfoById(s, caller);
    const out: ExpiringCertificateInfo[] = [];
    let withheld = 0;
    for (const row of rows) {
      const info = infoById.get(row.secret_id);
      if (!info) {
        withheld++;
        continue;
      }
      out.push({
        handle: info.handle,
        name: info.name,
        project: info.project,
        subject: row.subject,
        not_after: row.not_after,
        auto_renew: row.auto_renew,
        renew_before_days: row.renew_before_days,
        renewal_status: computeCertificateRenewalStatus(row),
      });
    }

    this.auditVaultRead(s, caller, {
      operation: "expiring_certificates",
      count: out.length,
      withheld,
    });
    return out;
  }

  /**
   * The stored ACME account, or null when the certificate was never
   * ACME-issued. The blob carries the account's private key, so it reads under
   * the same `read` gate and writes the same explicit `secret.read` row as
   * `getCertificatePrivateKey` — the absent-account case decrypts nothing
   * and records one `vault.read` row, `found: false`.
   *
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  async getAcmeAccount(
    secretId: string,
    caller?: CallerContext,
    handle?: string,
  ): Promise<string | null> {
    try {
      const s = this.assertUnlocked();
      const detail = { config: "acme_account" };
      this.judgeCaller(s, secretId, caller, "read", AuditEventType.SECRET_READ, detail, handle);

      const row = s.store.getCertificate(secretId);
      if (!row) {
        this.refuseAudited(
          s,
          AuditEventType.SECRET_READ,
          VaultError.certNotConfigured(),
          { config: "acme_account" },
          caller,
          { secretId },
        );
      }
      if (!row.acme_account_encrypted || !row.acme_account_iv || !row.acme_account_tag) {
        this.auditVaultRead(s, caller, { operation: "acme_account", found: false });
        return null;
      }

      const account = decryptText(
        s.kek,
        row.acme_account_encrypted,
        row.acme_account_iv,
        row.acme_account_tag,
        AAD_CERT_ACME_ACCOUNT(secretId),
      );

      s.auditLogger.log({
        eventType: AuditEventType.SECRET_READ,
        secretId,
        ...callerColumns(caller),
        detail: { config: "acme_account", ...callerInterfaceDetail(caller) },
        sessionId: this.sessionId ?? undefined,
        success: true,
      });

      return account;
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the certificate read failed unexpectedly`);
    }
  }

  // ---------------------------------------------------------------------------
  // Agents
  // ---------------------------------------------------------------------------

  /**
   * Governance is vault-wide by definition: a token
   * carrying a `project` claim or a non-empty `secrets` claim — `["*"]`
   * included — administers nothing here. The trusted path
   * passes no caller and is exempt; admin_scope does not waive it. The
   * refusal is audited before it throws, as every interface scope refusal is
   * (`auditGovernanceRefusal`, the governance case of `auditScopeRefusal`).
   * Ahead of that rule the caller is asked whether it still holds, its refusal
   * one failed row of the method's own `eventType` and `detail`.
   */
  private assertUnscopedGovernanceCaller(
    s: UnlockedState,
    caller: CallerContext | undefined,
    operation: string,
    eventType: AuditEventType,
    detail: Record<string, unknown> = {},
    secretId?: string,
  ): void {
    this.refuseEndedCaller(s, caller, eventType, detail, secretId);
    if (caller?.project !== undefined || (caller?.secrets?.length ?? 0) > 0) {
      this.auditGovernanceRefusal(caller, operation);
      throw VaultError.accessDenied("governance requires an unscoped admin token");
    }
  }

  /**
   * The row a governance-scope refusal leaves: `access.denied`'s first product
   * writer, `success: false`, no `secretId` (governance has no per-secret
   * referent), the operation in the detail. Public because the REST
   * governance-scope middleware refuses before the engine assertion is ever
   * reached and writes the same row from there — so a project-scoped token
   * probing `/api/v1/agents/*` leaves exactly one row whichever layer refuses
   * it; the engine's own row is the SDK/direct-mode row. It is the
   * governance case of `auditScopeRefusal` (`reason: "governance"`).
   */
  auditGovernanceRefusal(caller: CallerContext | undefined, operation: string): void {
    this.auditScopeRefusal(caller, operation, "governance");
  }

  /**
   * Write the `access.denied` row every interface scope refusal leaves — no
   * secret id, the refusing principal's columns, the operation as the interface
   * names it (`<METHOD> <path>` on REST, the tool or resource on MCP, the command
   * path on the CLI, the engine method for governance) and the branch that
   * refused. The row commits standalone before the interface
   * throws; a sealed engine throws `VAULT_LOCKED` from here instead.
   */
  auditScopeRefusal(
    caller: CallerContext | undefined,
    operation: string,
    reason: ScopeRefusalReason,
  ): void {
    const s = this.assertUnlocked();
    s.auditLogger.log({
      eventType: AuditEventType.ACCESS_DENIED,
      ...callerColumns(caller),
      detail: {
        operation,
        error: ErrorCode.ACCESS_DENIED,
        reason,
        ...callerInterfaceDetail(caller),
      },
      success: false,
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * The `access.denied` row a refusal of the egress proxy leaves. A sealed
   * engine throws `VAULT_LOCKED` from here instead.
   */
  auditProxyRefusal(caller: CallerContext | undefined, operation: string, code: ErrorCode): void {
    this.auditProxyRow(AuditEventType.ACCESS_DENIED, caller, operation, false, {
      error: code,
      reason: "proxy",
      ...callerInterfaceDetail(caller),
    });
  }

  /**
   * The `proxy.pass` row of what the egress proxy lets leave without a secret:
   * failed where `error` is given, with `pq_key_exchange: true` where the proxy
   * holds the request's upstream connection to a post-quantum key exchange. A
   * sealed engine throws `VAULT_LOCKED` from here instead.
   */
  auditProxyPass(
    caller: CallerContext | undefined,
    operation: string,
    error?: ErrorCode,
    options?: { pqKeyExchange?: true },
  ): void {
    this.auditProxyRow(AuditEventType.PROXY_PASS, caller, operation, error === undefined, {
      ...callerInterfaceDetail(caller),
      ...(options?.pqKeyExchange ? { pq_key_exchange: true } : {}),
      ...(error === undefined ? {} : { error }),
    });
  }

  private auditProxyRow(
    eventType: AuditEventType,
    caller: CallerContext | undefined,
    operation: string,
    success: boolean,
    detail: Record<string, unknown>,
  ): void {
    const s = this.assertUnlocked();
    s.auditLogger.log({
      eventType,
      ...callerColumns(caller),
      detail: { operation: operation.slice(0, MAX_PROXY_REFUSAL_OPERATION_CHARS), ...detail },
      success,
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * Register an agent — the named identity a token may later be issued to.
   * Governance operations have no per-secret referent, so the
   * `admin` check lives at the interface (REST route / CLI token path); the
   * engine adds the one vault-wide rule — a project-claimed caller is refused —
   * and asks whether the `caller` still holds. It is attribution besides:
   * NULL principal columns mark the trusted local path.
   */
  registerAgent(input: RegisterAgentInput, caller?: CallerContext): Agent {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "registerAgent", AuditEventType.AGENT_REGISTER);
    try {
      return s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        const row = s.agentRegistry.register(input);

        s.auditLogger.log({
          eventType: AuditEventType.AGENT_REGISTER,
          ...callerColumns(caller),
          detail: {
            name: row.name,
            ...(row.owner !== null ? { owner: row.owner } : {}),
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });

        return s.agentRegistry.toAgent(row);
      });
    } catch (err) {
      this.refuseAudited(s, AuditEventType.AGENT_REGISTER, err, {}, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
  }

  /** Governance read: one `vault.read` row on success; the caller meets the unscoped-token rule and attributes the row. */
  getAgent(name: string, caller?: CallerContext): Agent {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "getAgent", AuditEventType.VAULT_READ, {
      operation: "get_agent",
    });
    let row: AgentRow;
    try {
      row = s.agentRegistry.getByName(name);
    } catch (err) {
      this.refuseAudited(s, AuditEventType.VAULT_READ, err, { operation: "get_agent" }, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
    const agent = s.agentRegistry.toAgent(row);
    this.auditVaultRead(s, caller, { operation: "get_agent", found: true });
    return agent;
  }

  /** Governance read: one `vault.read` row on success; the caller meets the unscoped-token rule and attributes the row. */
  listAgents(status: AgentStatus | "all" = AgentStatus.ACTIVE, caller?: CallerContext): Agent[] {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "listAgents", AuditEventType.VAULT_READ, {
      operation: "list_agents",
    });
    const now = Date.now();
    const agents = s.agentRegistry.list(status).map((row) => s.agentRegistry.toAgent(row, now));
    this.auditVaultRead(s, caller, {
      operation: "list_agents",
      status: closedFilter(status, AGENT_STATUS_FILTERS),
      count: agents.length,
    });
    return agents;
  }

  /**
   * Replace an agent's two metadata fields — an omitted field is cleared. The
   * audited `fields` are the ones the request carried; their complement is what
   * the replace cleared.
   */
  updateAgent(name: string, input: UpdateAgentInput, caller?: CallerContext): Agent {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "updateAgent", AuditEventType.AGENT_UPDATE);
    const fields = (["description", "owner"] as const).filter(
      (field) => input[field] !== undefined,
    );

    try {
      return s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        const row = s.agentRegistry.updateMetadata(name, input);

        s.auditLogger.log({
          eventType: AuditEventType.AGENT_UPDATE,
          ...callerColumns(caller),
          detail: { name: row.name, fields, ...callerInterfaceDetail(caller) },
          sessionId: this.sessionId ?? undefined,
        });

        return s.agentRegistry.toAgent(row);
      });
    } catch (err) {
      this.refuseAudited(s, AuditEventType.AGENT_UPDATE, err, {}, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
  }

  /** Reactivate a deactivated agent. Status only: tokens revoked on the way out stay revoked. */
  activateAgent(name: string, caller?: CallerContext): Agent {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "activateAgent", AuditEventType.AGENT_ACTIVATE);
    try {
      return s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        const row = s.agentRegistry.setStatus(name, AgentStatus.ACTIVE);

        s.auditLogger.log({
          eventType: AuditEventType.AGENT_ACTIVATE,
          ...callerColumns(caller),
          detail: { name: row.name, ...callerInterfaceDetail(caller) },
          sessionId: this.sessionId ?? undefined,
        });

        return s.agentRegistry.toAgent(row);
      });
    } catch (err) {
      this.refuseAudited(s, AuditEventType.AGENT_ACTIVATE, err, {}, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
  }

  /**
   * Deactivate an agent and revoke every token it still holds, in one
   * transaction: a deactivation that left live tokens behind would be
   * governance theatre. Grants are kept — reactivation restores the agent's
   * standing, and the tokens are the part that cannot be un-issued.
   * Idempotent on an already-inactive agent: 0 tokens, still audited, and the
   * status write is skipped so a repeat call cannot re-stamp `deactivated_at`.
   */
  deactivateAgent(name: string, caller?: CallerContext): { revoked_tokens: number } {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(
      s,
      caller,
      "deactivateAgent",
      AuditEventType.AGENT_DEACTIVATE,
    );
    try {
      return s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        const existing = s.agentRegistry.getByName(name);
        const row =
          existing.status === AgentStatus.INACTIVE
            ? existing
            : s.agentRegistry.setStatus(name, AgentStatus.INACTIVE);
        const revokedTokens = this.revokeLiveTokensForAgent(s, row.id, "agent_deactivated", caller);

        s.auditLogger.log({
          eventType: AuditEventType.AGENT_DEACTIVATE,
          ...callerColumns(caller),
          detail: {
            name: row.name,
            revoked_tokens: revokedTokens,
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });

        return { revoked_tokens: revokedTokens };
      });
    } catch (err) {
      this.refuseAudited(s, AuditEventType.AGENT_DEACTIVATE, err, {}, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
  }

  /**
   * Delete an agent: revoke its live tokens, remove every grant it holds and
   * drop the registry row — one transaction, so a partial deletion cannot
   * leave a nameless identity holding permissions. The issued-token rows
   * survive with a NULL `agent_id` (FK ON DELETE SET NULL): the token history
   * is the audit trail's to keep, not the agent's. Once it has committed, the
   * kept response headers of that name go from this engine's memory.
   */
  deleteAgent(
    name: string,
    caller?: CallerContext,
  ): { revoked_tokens: number; removed_grants: number } {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "deleteAgent", AuditEventType.AGENT_DELETE);
    let deleted: {
      registered: string;
      result: { revoked_tokens: number; removed_grants: number };
    };
    try {
      deleted = s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        const row = s.agentRegistry.getByName(name);
        const revokedTokens = this.revokeLiveTokensForAgent(s, row.id, "agent_deleted", caller);

        const removed = s.store.deletePoliciesForPrincipal("agent", row.name);
        for (const policy of removed) {
          s.auditLogger.log({
            eventType: AuditEventType.POLICY_REVOKE,
            secretId: policy.secret_id,
            ...callerColumns(caller),
            detail: {
              policy_id: policy.id,
              reason: "agent_deleted",
              ...callerInterfaceDetail(caller),
            },
            sessionId: this.sessionId ?? undefined,
          });
        }

        s.agentRegistry.delete(row.name);

        s.auditLogger.log({
          eventType: AuditEventType.AGENT_DELETE,
          ...callerColumns(caller),
          detail: {
            name: row.name,
            revoked_tokens: revokedTokens,
            removed_grants: removed.length,
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });

        return {
          registered: row.name,
          result: { revoked_tokens: revokedTokens, removed_grants: removed.length },
        };
      });
    } catch (err) {
      this.refuseAudited(s, AuditEventType.AGENT_DELETE, err, {}, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
    forgetKeptRecordsOfAgent(this.keptHeaderRecords, deleted.registered);
    return deleted.result;
  }

  /**
   * Revoke every live token of one agent, mirroring the revocation onto its
   * issued-token row. Run inside the agent-lifecycle transactions, so the
   * revocations commit with the status change that caused them. `revoked_tokens`
   * stays the revocation truth `verifyToken` consults — each entry carries its
   * token's own registry expiry, which outlives the token by
   * construction.
   */
  private revokeLiveTokensForAgent(
    s: UnlockedState,
    agentId: string,
    reason: "agent_deactivated" | "agent_deleted",
    caller?: CallerContext,
  ): number {
    const now = Date.now();
    const live = s.store.listLiveTokensForAgent(agentId, now);

    for (const { jti, expires_at } of live) {
      s.store.insertRevokedToken(jti, expires_at);
      s.store.markIssuedTokenRevoked(jti, now);

      s.auditLogger.log({
        eventType: AuditEventType.TOKEN_REVOKE,
        ...callerColumns(caller),
        detail: { jti, reason, ...callerInterfaceDetail(caller) },
        sessionId: this.sessionId ?? undefined,
      });
    }

    return live.length;
  }

  // ---------------------------------------------------------------------------
  // Policies
  // ---------------------------------------------------------------------------

  /**
   * Grant a per-secret access policy. Administrative operation: a
   * token-derived caller needs an `admin` grant on the secret — the first row
   * included, which is why the first grant on every secret
   * comes from the trusted local path (CLI, in-process SDK) or an admin-scoped
   * user-type token; otherwise a principal denied every other permission could
   * grant itself one.
   *
   * `create` is refused: a policy row is keyed by an existing secret, so the
   * permission to *add* secrets has no per-secret referent and is enforced
   * where it is decidable — the token's own scope at the interface layer.
   *
   * An `agent` principal must be registered and active: the
   * registry is the identity authority, so a grant cannot name an identity the
   * vault does not know. `tool`, `user` and `project` principals are unaffected.
   */
  grantPolicy(
    input: Omit<GrantPolicyInput, "createdBy">,
    createdBy: string,
    caller?: CallerContext,
  ): AccessPolicy {
    if (input.permissions.includes("create" as Permission)) {
      throw VaultError.invalidInput(CREATE_NOT_GRANTABLE_MESSAGE);
    }
    assertExpiresAt(input.expiresAt);
    const s = this.assertUnlocked();
    const eventType = AuditEventType.POLICY_GRANT;
    this.refuseEndedCaller(s, caller, eventType, { policy: "access" }, input.secretId);
    if (input.principalType === "agent") {
      try {
        s.agentRegistry.assertActive(input.principalId);
      } catch (err) {
        this.refuseAudited(s, eventType, err, {}, caller, { codes: REGISTRY_REFUSALS });
      }
    }
    const denied = {
      policy: "access",
      principal: `${input.principalType}:${input.principalId}`,
    };
    this.checkResolvedCallerPolicy(
      s,
      input.secretId,
      caller,
      "admin",
      eventType,
      denied,
      undefined,
    );
    const refusal = { eventType, detail: denied, secretId: input.secretId };
    return this.writeUnderCaller(s, caller, refusal, () => {
      const policy = s.policyEngine.grantPolicy({ ...input, createdBy });

      s.auditLogger.log({
        eventType: AuditEventType.POLICY_GRANT,
        secretId: input.secretId,
        ...callerColumns(caller),
        detail: {
          policy_id: policy.id,
          principal: `${input.principalType}:${input.principalId}`,
          ...callerInterfaceDetail(caller),
        },
        sessionId: this.sessionId ?? undefined,
      });

      return policy;
    });
  }

  /**
   * `expectedSecretId` is the secret the interface resolved from its own path
   * — a policy belonging to any other secret refuses exactly like an unknown
   * id, so the cross-secret IDOR guard needs no caller-less membership read.
   */
  revokePolicy(policyId: string, caller?: CallerContext, expectedSecretId?: string): void {
    const s = this.assertUnlocked();
    // Resolved up front for the caller check; the lookup also lets the audit
    // row name the secret the revoked grant belonged to.
    const existing = s.store.getPolicy(policyId);
    const eventType = AuditEventType.POLICY_REVOKE;
    this.refuseEndedCaller(s, caller, eventType, { policy: "access" }, existing?.secret_id);
    if (!existing) {
      this.refuseAudited(
        s,
        AuditEventType.POLICY_REVOKE,
        new VaultError(ErrorCode.POLICY_NOT_FOUND, `Policy not found: ${policyId}`),
        {},
        caller,
      );
    }
    if (expectedSecretId !== undefined && existing.secret_id !== expectedSecretId) {
      this.refuseAudited(
        s,
        AuditEventType.POLICY_REVOKE,
        new VaultError(ErrorCode.POLICY_NOT_FOUND, `Policy not found: ${policyId}`),
        {},
        caller,
        { secretId: existing.secret_id },
      );
    }
    const denied = { policy: "access", policy_id: policyId };
    this.checkResolvedCallerPolicy(
      s,
      existing.secret_id,
      caller,
      "admin",
      eventType,
      denied,
      undefined,
    );
    const refusal = { eventType, detail: denied, secretId: existing.secret_id };
    this.writeUnderCaller(s, caller, refusal, () => {
      s.policyEngine.revokePolicy(policyId);

      s.auditLogger.log({
        eventType: AuditEventType.POLICY_REVOKE,
        secretId: existing.secret_id,
        ...callerColumns(caller),
        detail: { policy_id: policyId, ...callerInterfaceDetail(caller) },
        sessionId: this.sessionId ?? undefined,
      });
    });
  }

  /**
   * `handle` is the string the interface resolved the id from — it lets a
   * concealed refusal read exactly like an unknown handle; absent, the
   * refusal reads "Secret not found".
   */
  listPolicies(secretId?: string, caller?: CallerContext, handle?: string): AccessPolicy[] {
    const s = this.assertUnlocked();
    if (secretId) {
      this.judgeCaller(
        s,
        secretId,
        caller,
        "read",
        AuditEventType.SECRET_READ,
        { config: "access_policies" },
        handle,
      );
    } else {
      this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "list_policies" });
    }
    // A scoped token caller must name the secret it is asking about: the
    // vault-wide listing cannot be checked against a single secret's policies.
    // The exempt class is not scoped — an admin-scoped user token and the
    // `--allow-tokenless` stdio server's synthetic caller list vault-wide
    // exactly as the absent caller they stand in for does.
    if (caller && !isAdminUserCaller(caller) && !secretId) {
      throw VaultError.invalidInput("A secret id is required to list access policies");
    }
    const policies = s.policyEngine.listPolicies(secretId);
    if (secretId) {
      this.auditConfigRead(s, secretId, caller, { config: "access_policies" });
    } else {
      this.auditVaultRead(s, caller, { operation: "list_policies", count: policies.length });
    }
    return policies;
  }

  /**
   * Write one cell of the permission matrix — replace semantics for the
   * (agent, secret) pair. The existing grant/revoke pair is two
   * calls against a schema that permits duplicate rows, so a matrix edit built
   * from them can leave a cell holding two grants or none; this removes every
   * row the agent holds on the secret and writes at most one back, in a single
   * transaction with its audit rows.
   *
   * Empty `permissions` clears the cell. `gated_before`/`gated_after` report
   * whether any principal held an active row on the secret before and after the write,
   * both read inside the transaction — under explicit grant they describe the
   * matrix, not an enforcement mode: a secret with no cells is reachable by no
   * agent- or tool-type token. `create` is refused exactly as in
   * {@link grantPolicy} — same reason, same message — and the per-secret
   * `admin` check runs for a token-derived caller before anything is written.
   */
  setAgentPermissions(
    agentName: string,
    secretId: string,
    permissions: Permission[],
    expiresAt: number | undefined,
    createdBy: string,
    caller?: CallerContext,
  ): SetAgentPermissionsResult {
    if (permissions.includes("create" as Permission)) {
      throw VaultError.invalidInput(CREATE_NOT_GRANTABLE_MESSAGE);
    }
    assertExpiresAt(expiresAt);
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(
      s,
      caller,
      "setAgentPermissions",
      AuditEventType.POLICY_GRANT,
      { policy: "access", via: "matrix" },
      secretId,
    );
    try {
      s.agentRegistry.assertActive(agentName);
    } catch (err) {
      this.refuseAudited(s, AuditEventType.POLICY_GRANT, err, {}, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
    const denied = { policy: "access", principal: `agent:${agentName}`, via: "matrix" };
    this.checkResolvedCallerPolicy(
      s,
      secretId,
      caller,
      "admin",
      AuditEventType.POLICY_GRANT,
      denied,
      undefined,
    );

    const refusal = { eventType: AuditEventType.POLICY_GRANT, detail: denied, secretId };
    return this.writeUnderCaller(s, caller, refusal, () => {
      const gatedBefore = s.policyEngine.hasActivePolicies(secretId);

      const removed = s.store.deletePoliciesForPrincipalOnSecret(secretId, "agent", agentName);
      for (const row of removed) {
        s.auditLogger.log({
          eventType: AuditEventType.POLICY_REVOKE,
          secretId,
          ...callerColumns(caller),
          detail: { policy_id: row.id, replaced: true, ...callerInterfaceDetail(caller) },
          sessionId: this.sessionId ?? undefined,
        });
      }

      let policy: AccessPolicy | null = null;
      if (permissions.length > 0) {
        policy = s.policyEngine.grantPolicy({
          secretId,
          principalType: "agent",
          principalId: agentName,
          permissions,
          expiresAt,
          createdBy,
        });

        s.auditLogger.log({
          eventType: AuditEventType.POLICY_GRANT,
          secretId,
          ...callerColumns(caller),
          detail: {
            policy_id: policy.id,
            principal: `agent:${agentName}`,
            ...callerInterfaceDetail(caller),
          },
          sessionId: this.sessionId ?? undefined,
        });
      }

      return {
        policy,
        gated_before: gatedBefore,
        gated_after: s.policyEngine.hasActivePolicies(secretId),
      };
    });
  }

  /**
   * The agent's row of the matrix: its non-expired grants with the secret
   * handle resolved. Governance read — one `vault.read` row on success;
   * the caller meets the unscoped-token rule and attributes the row.
   * Registration is checked with `getByName`, not `assertActive`: deactivation
   * keeps an agent's grants (see {@link deactivateAgent}), so hiding them would
   * misreport what a reactivation would restore. A grant whose secret no longer
   * resolves is skipped rather than reported handle-less.
   */
  listAgentPolicies(agentName: string, caller?: CallerContext): AgentPolicy[] {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "listAgentPolicies", AuditEventType.VAULT_READ, {
      operation: "list_agent_policies",
    });
    let name: string;
    try {
      name = s.agentRegistry.getByName(agentName).name;
    } catch (err) {
      this.refuseAudited(
        s,
        AuditEventType.VAULT_READ,
        err,
        { operation: "list_agent_policies" },
        caller,
        { codes: REGISTRY_REFUSALS },
      );
    }
    const now = Date.now();

    const handles = new Map(
      s.secretManager.listSecretsWithIds().map((entry) => [entry.id, entry.info.handle]),
    );

    const listed: AgentPolicy[] = [];
    for (const policy of s.store.listPoliciesByPrincipal("agent", name)) {
      if (policy.expires_at !== null && policy.expires_at <= now) continue;
      const handle = handles.get(policy.secret_id);
      if (handle === undefined) continue;

      listed.push({
        policy_id: policy.id,
        secret_id: policy.secret_id,
        handle,
        permissions: policy.permissions,
        expires_at: policy.expires_at,
        created_at: policy.created_at,
      });
    }

    this.auditVaultRead(s, caller, { operation: "list_agent_policies", count: listed.length });
    return listed;
  }

  // ---------------------------------------------------------------------------
  // Audit
  // ---------------------------------------------------------------------------

  /**
   * Query the audit log. `scope` carries the requesting token's non-permission
   * scope dimensions (project, secret-name patterns): rows about a secret the
   * token may not address are dropped, so a project- or name-scoped admin token
   * can no longer read every secret's audit detail — nor use `secret_id` as a
   * targeted oracle. Rows without a `secret_id` (vault lifecycle, token
   * issuance, server start) stay visible, except a failed row of a per-secret
   * event type or `access.denied`, whose detail may name a handle; no row of a
   * type in the store's `HIDDEN_FROM_SCOPED_READER_TYPES` is visible to a
   * scoped token.
   *
   * The visibility filter is applied inside the query, ahead of `limit`, so a
   * scoped token gets up to `limit` rows it may see. An absent scope is the
   * unrestricted case: no filtering work is done at all.
   */
  queryAudit(
    options?: AuditQueryOptions,
    scope?: AuditVisibilityScope,
    caller?: CallerContext,
  ): DecryptedAuditEvent[] {
    assertAuditTimes(options);
    assertAuditLimitAndSecretId(options);
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "audit_query" });
    const page = s.auditQuery.query(this.scopedAuditOptions(s, options, scope));
    this.auditTrailRead(s, caller, "audit_query", options, page.length);
    return page;
  }

  /**
   * Count what `queryAudit` would list for the same options, scope and caller, every row the
   * filters admit: a `limit` is ignored and no detail is read. Its `vault.read` row is written
   * after the read, so the total does not hold it.
   */
  countAudit(
    options?: AuditQueryOptions,
    scope?: AuditVisibilityScope,
    caller?: CallerContext,
  ): AuditCounts {
    assertAuditTimes(options);
    assertAuditLimitAndSecretId(options);
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "audit_count" });
    const counts = s.auditQuery.count(this.scopedAuditOptions(s, options, scope));
    this.auditTrailRead(s, caller, "audit_count", { ...options, limit: undefined }, counts.total);
    return counts;
  }

  /** The options with the secrets a scoped reader may see; an absent or empty scope restricts nothing. */
  private scopedAuditOptions(
    s: UnlockedState,
    options: AuditQueryOptions | undefined,
    scope: AuditVisibilityScope | undefined,
  ): AuditQueryOptions | undefined {
    if (!scope || (scope.project === undefined && !scope.secrets?.length)) return options;
    const visible = s.secretManager
      .listSecretsWithIds()
      .filter(
        (entry) =>
          (scope.project === undefined || entry.info.project === scope.project) &&
          matchesSecretNameScope(entry.info.name, scope.secrets),
      )
      .map((entry) => entry.id);
    return { ...options, visibleSecretIds: visible };
  }

  /** A trail query's `vault.read` row: its operation, its filters, and the rows it read. */
  private auditTrailRead(
    s: UnlockedState,
    caller: CallerContext | undefined,
    operation: "audit_query" | "audit_count",
    options: AuditQueryOptions | undefined,
    count: number,
  ): void {
    this.auditVaultRead(s, caller, { operation, ...auditQueryFilters(options), count });
  }

  /**
   * Record a server start in the tamper-evident trail — one row per stdio
   * server start, per listener (a `proxy.sock` aside) and per trusted uid.
   * The stdio MCP server writes it before its guard and server are
   * constructed: the waiver (`tokenless: true`), the token-bearing start
   * (`tokenless: false` plus the launch token's `subject`) and the refused
   * start (`success: false` with the refusal code). The MCP Streamable HTTP,
   * REST and egress proxy TCP listeners write it once per listener with the
   * bound `port` and `host`, never per session; a consumer's ssh-agent socket
   * once per socket with its `consumer` (`tokenless: true` — the ssh-agent
   * protocol carries no token). The egress proxy writes one more per trusted
   * socket, with its `consumer`, and per trusted uid, with its `consumer`, the
   * `uid` and the TCP listener's `port` and `host` (both `tokenless: true`).
   * The TCP listener's row also records the blind-tunnel specs the proxy holds
   * as `pass_connect`, one `{ agent, hosts, deny?, tunnels?, rate?, pq? }` per
   * spec in their order, where it is handed a list that is not empty, and as
   * `proxy_ca` the algorithm of the CA it intercepts with and, where agents
   * are served a classical one, that CA's, their names and whether it has
   * expired.
   *
   * Deliberately unattributed (NULL principal columns, `vault.unlock` shape):
   * a server start is a process-level event, not a requesting principal's
   * operation — the subject rides in the detail. No state mutation
   * accompanies it, so no outer transaction is needed — chain linearity is
   * handled inside the logger.
   *
   * Fail-closed by omission: this method does not swallow write failures, so a
   * caller that cannot record the start must not proceed to serve. On the
   * refusal branch that means an audit-write failure replaces `TOKEN_REQUIRED`
   * as the thrown error — both outcomes refuse the start.
   */
  auditServerStart(options: {
    transport: ServerTransport;
    tokenless: boolean;
    ttyPrompt?: boolean;
    subject?: string;
    port?: number;
    host?: string;
    consumer?: string;
    uid?: number;
    passConnect?: readonly {
      agent: string;
      hosts: readonly string[];
      deny?: readonly string[];
      tunnels?: number;
      rate?: number;
      pq?: "require";
    }[];
    proxyCa?: {
      algorithm: string;
      classical?: { algorithm: string; agents: readonly string[]; expired?: true };
    };
    success?: false;
    error?: ErrorCode;
  }): void {
    const s = this.assertUnlocked();
    const { proxyCa } = options;
    const classicalCa = proxyCa?.classical;
    s.auditLogger.log({
      eventType: AuditEventType.SERVER_START,
      detail: {
        transport: options.transport,
        tokenless: options.tokenless,
        tty_prompt: options.ttyPrompt ?? false,
        ...(options.subject !== undefined ? { subject: options.subject } : {}),
        ...(options.port !== undefined ? { port: options.port } : {}),
        ...(options.host !== undefined ? { host: options.host } : {}),
        ...(options.consumer !== undefined ? { consumer: options.consumer } : {}),
        ...(options.uid !== undefined ? { uid: options.uid } : {}),
        ...(options.passConnect !== undefined && options.passConnect.length > 0
          ? {
              pass_connect: options.passConnect.map((spec) => ({
                agent: spec.agent,
                hosts: spec.hosts,
                ...(spec.deny !== undefined ? { deny: spec.deny } : {}),
                ...(spec.tunnels !== undefined ? { tunnels: spec.tunnels } : {}),
                ...(spec.rate !== undefined ? { rate: spec.rate } : {}),
                ...(spec.pq !== undefined ? { pq: spec.pq } : {}),
              })),
            }
          : {}),
        ...(proxyCa !== undefined
          ? {
              proxy_ca: {
                key_algorithm: proxyCa.algorithm,
                ...(classicalCa !== undefined
                  ? {
                      classical: {
                        key_algorithm: classicalCa.algorithm,
                        agents: classicalCa.agents,
                        ...(classicalCa.expired === true ? { expired: true } : {}),
                      },
                    }
                  : {}),
              },
            }
          : {}),
        ...(options.error ? { error: options.error } : {}),
      },
      success: options.success ?? true,
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * The graceful counterpart of `auditServerStart`: one
   * row per started listener, written by the process's shutdown path before
   * `destroy()`. Unattributed like the start. Throws on a sealed vault exactly
   * as the start does — the caller decides that a stop it cannot record must
   * not block the shutdown (the CLI and `harpoc-mcp` wrap it in a try/catch);
   * a crash or SIGKILL leaves a start without a stop, and that is the record.
   */
  auditServerStop(options: {
    transport: ServerTransport;
    tokenless: boolean;
    port?: number;
    consumer?: string;
    uid?: number;
    uptimeMs: number;
    trigger: ServerStopTrigger;
  }): void {
    const s = this.assertUnlocked();
    s.auditLogger.log({
      eventType: AuditEventType.SERVER_STOP,
      detail: {
        transport: options.transport,
        tokenless: options.tokenless,
        ...(options.port !== undefined ? { port: options.port } : {}),
        ...(options.consumer !== undefined ? { consumer: options.consumer } : {}),
        ...(options.uid !== undefined ? { uid: options.uid } : {}),
        uptime_ms: options.uptimeMs,
        trigger: options.trigger,
      },
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * Record an OAuth flow that ended behind its start and outside the engine: one
   * failed `oauth.callback` row on the secret, with the flow's position as
   * `action`. An end that `assertFlowPending` or `completeOAuthFlow` answered is
   * not for it: they write their own row, without an `action`. It holds the
   * error's code alone, never its text, which can be a provider's.
   *
   * It takes no caller: a flow can end long after the call that started it, and
   * a principal here would read as an act of his. It does not slide the session:
   * the end of a flow is no use of the vault. Throws on a sealed engine.
   */
  auditOAuthFlowFailure(
    secretId: string,
    action: "start" | "callback" | "exchange" | "device_start" | "poll",
    error: unknown,
  ): void {
    this.auditRefusedFlow(this.assertUnlockedWithoutSlide(), secretId, error, { action });
  }

  /**
   * Record an ACME order that ended between the engine's check ahead of it and
   * its write, where no method of the engine is at work: one failed row,
   * `cert.issue` without a secret for an issuance, else `cert.renew` on the
   * secret, with the check's `action`: `update_certificate` and
   * `import_certificate` say that the CA has issued. It holds the error's code
   * alone, never its text or name, which can be a CA's or a callback's.
   *
   * `caller` is attribution alone, asked neither whether it still holds nor for
   * a grant: a refusal here would lose the order's row. Throws on a sealed
   * engine.
   */
  auditCertificateFailure(
    operation:
      | { kind: "issue"; name: string; project?: string }
      | { kind: "renew" | "rekey"; secretId: string },
    error: unknown,
    caller?: CallerContext,
  ): void {
    const s = this.assertUnlocked();
    if (operation.kind === "issue") {
      const detail = { name: operation.name, action: "acme_issue" };
      this.auditDenied(s, AuditEventType.CERT_ISSUE, error, detail, undefined, caller);
      return;
    }
    const detail = {
      action: "acme_renew",
      ...(operation.kind === "rekey" ? { rekey: true } : {}),
    };
    this.auditDenied(s, AuditEventType.CERT_RENEW, error, detail, operation.secretId, caller);
  }

  /**
   * Record a scheduled renewal that failed after its retries: the round's one
   * summary, behind the rows each attempt has left. NULL principal: the
   * scheduler is the trusted local path, like `auditServerStart`. Throws on
   * a sealed engine; the scheduler swallows that (the audit write must not
   * halt the loop).
   */
  auditCertRenewFailure(secretId: string, error: unknown): void {
    const s = this.assertUnlocked();
    s.auditLogger.log({
      eventType: AuditEventType.CERT_RENEW,
      secretId,
      detail: { action: "scheduled_renewal", error: errorCodeOf(error) },
      success: false,
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * The current audit-chain tail as an exportable anchor: this call's own
   * `vault.read` row, written first, so the anchor anchors it. The anchor
   * contains nothing sensitive — its value against tail truncation and rollback
   * comes entirely from the operator storing it OFF-HOST (the vault cannot
   * supply that trust domain itself).
   */
  getAuditChainTail(caller?: CallerContext): AuditChainAnchor | null {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "audit_anchor" });
    this.auditVaultRead(s, caller, { operation: "audit_anchor" });
    return this.chainTailAnchor(s);
  }

  /**
   * Verify the tamper-evidence HMAC chain over the audit log. With an anchor,
   * additionally assert the anchored row still exists with exactly that link —
   * detecting tail truncation and rollback, which the chain alone cannot see.
   * The result always carries the current tail for comparison/re-anchoring.
   */
  verifyAuditChain(
    options?: { anchor?: AuditChainAnchor },
    caller?: CallerContext,
  ): AuditChainVerificationReport {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, { operation: "audit_verify" });
    const anchor = options?.anchor;
    if (anchor && anchor.vault_id !== s.vaultId) {
      throw new VaultError(
        ErrorCode.INVALID_INPUT,
        `Anchor was taken from a different vault (anchor ${anchor.vault_id}, this vault ${s.vaultId})`,
      );
    }
    this.auditVaultRead(s, caller, { operation: "audit_verify" });
    const verification = s.auditQuery.verifyChain(
      anchor
        ? { lastId: anchor.last_id, rowHmac: new Uint8Array(Buffer.from(anchor.row_hmac, "hex")) }
        : undefined,
    );
    return { ...verification, tail: this.chainTailAnchor(s) };
  }

  private chainTailAnchor(s: UnlockedState): AuditChainAnchor | null {
    const tail = s.auditQuery.chainTail();
    if (!tail) return null;
    return {
      format: AUDIT_CHAIN_ANCHOR_FORMAT,
      vault_id: s.vaultId,
      last_id: tail.lastId,
      timestamp: tail.timestamp,
      row_hmac: Buffer.from(tail.rowHmac).toString("hex"),
    };
  }

  // ---------------------------------------------------------------------------
  // JWT Auth
  // ---------------------------------------------------------------------------

  /**
   * Create a scoped JWT API token. HMAC-SHA256 signed.
   *
   * `options.secrets` entries are secret-name patterns (thesis §4.7): literal
   * names or `*` wildcards (`db-*`). Each entry is validated against the
   * pattern grammar — name characters plus `*`, no other meta-characters.
   *
   * `options.principalType` sets the token's principal identity for
   * per-secret policy matching (thesis §4.7): agent, tool or user — the claim
   * is always minted (default agent). `project` is not issuable; project
   * principals derive from the token's project claim.
   *
   * An agent-typed subject must be a registered, active agent —
   * the registration gate is what makes the registry authoritative rather than
   * advisory. The claims metadata of every issued token is recorded in
   * `issued_tokens` in the same transaction as its `token.create` row; the JWT
   * itself is never stored.
   *
   * `options.rotation` marks an issuer-side re-mint (deployment model B, M2 —
   * `TokenRotationScheduler`): the row gains `rotation: true`, and before the
   * mint the subject's registration and the replaced token's revocation are
   * judged by `assertRotationLive`, whose refusals are audited. Without it the
   * success row is as before.
   *
   * The agent is asked again as the first statement of the transaction that
   * records the token, which is signed behind it, so none is signed for an
   * agent another process deactivated or deleted meanwhile, nor for one
   * registered under its name since: the registration judged first is the only
   * one the token can go to.
   */
  createToken(
    subject: string,
    scope: Permission[],
    ttlMs: number = 3600_000,
    options?: {
      project?: string;
      secrets?: string[];
      principalType?: TokenPrincipalType;
      label?: string;
      rotation?: { previousJti?: string };
    },
  ): string {
    const s = this.assertUnlocked();
    const effectiveType = options?.principalType ?? "agent";
    let judged: AgentRow | undefined;

    try {
      for (const pattern of options?.secrets ?? []) {
        if (!isValidSecretNamePattern(pattern)) {
          throw new VaultError(
            ErrorCode.INVALID_SECRET_NAME,
            `Invalid secret name pattern: "${pattern}" — letters, digits, "_", "-" and "*" wildcards only`,
          );
        }
      }

      if (
        options?.principalType !== undefined &&
        !Object.values(TokenPrincipalTypeValues).includes(options.principalType)
      ) {
        throw new VaultError(
          ErrorCode.INVALID_INPUT,
          `Invalid principal type: "${options.principalType as string}". Valid: agent, tool, user`,
        );
      }

      if (options?.label !== undefined && options.label.length > TOKEN_LABEL_MAX_LENGTH) {
        throw VaultError.invalidInput(`Token label exceeds ${TOKEN_LABEL_MAX_LENGTH} characters`);
      }

      if (!isDateMillis(ttlMs)) throw notDateMillis("ttlMs");

      if (options?.rotation !== undefined) {
        judged = this.assertRotationLive(s, subject, effectiveType, options.rotation.previousJti);
      } else if (effectiveType === "agent") {
        judged = s.agentRegistry.assertActive(subject);
      }
    } catch (err) {
      if (options?.rotation !== undefined) throw err;
      this.refuseAudited(s, AuditEventType.TOKEN_CREATE, err, {}, undefined, {
        codes: TOKEN_REFUSALS,
      });
    }

    const effectiveTtl = Math.min(Math.max(ttlMs, 0), MAX_TOKEN_TTL_MS);
    const now = Math.floor(Date.now() / 1000);
    const payload: VaultApiToken = {
      sub: subject,
      vault_id: s.vaultId,
      scope,
      iat: now,
      exp: now + Math.floor(effectiveTtl / 1000),
      jti: generateUUIDv7(),
      principal_type: effectiveType,
    };

    if (options?.project) payload.project = options.project;
    if (options?.secrets?.length) payload.secrets = options.secrets;

    const mint = (): string => {
      // Another process can deactivate the agent, or delete it and register its name again, since
      // the judgement above: either ending revokes the tokens it finds, so none may follow it.
      const agent = effectiveType === "agent" ? s.agentRegistry.assertActive(subject) : undefined;
      if (agent?.id !== judged?.id) throw VaultError.agentNotFound(subject);
      const token = this.signJwt(payload);
      s.store.insertIssuedToken({
        jti: payload.jti,
        subject,
        principal_type: effectiveType,
        agent_id: agent ? agent.id : null,
        scope,
        // The registry row mirrors the claims the JWT actually carries: an
        // empty narrowing sets no claim, and a stored `[]` would read as
        // "restricted to nothing" for a token that is in fact unrestricted.
        project: options?.project || null,
        secrets: options?.secrets?.length ? options.secrets : null,
        label: options?.label ?? null,
        issued_at: Date.now(),
        // The JWT exp is in seconds; the registry column is milliseconds.
        expires_at: payload.exp * 1000,
        revoked_at: null,
      });

      s.auditLogger.log({
        eventType: AuditEventType.TOKEN_CREATE,
        detail: {
          subject,
          jti: payload.jti,
          scope,
          project: options?.project,
          principal_type: effectiveType,
          ...(options?.label !== undefined ? { label: options.label } : {}),
          ...(options?.rotation !== undefined ? { rotation: true } : {}),
        },
        sessionId: this.sessionId ?? undefined,
      });
      return token;
    };
    try {
      return s.store.transaction(mint);
    } catch (err) {
      const detail = options?.rotation === undefined ? {} : rotationDetail(subject, effectiveType);
      this.refuseAudited(s, AuditEventType.TOKEN_CREATE, err, detail, undefined, {
        codes: TOKEN_REFUSALS,
      });
    }
  }

  /**
   * The issuer-side rotation's gate (deployment model B, M2): a re-mint goes
   * ahead only while the subject is still a registered, active agent — judged
   * first, so a deactivation reads `AGENT_INACTIVE` and a deletion
   * `AGENT_NOT_FOUND` although both also revoked the replaced token — and the
   * token it replaces was not revoked: `revoked_tokens`, the revocation truth,
   * or the registry's `revoked_at` mirror, which outlives the denylist entry
   * pruned at the token's expiry (a re-mint delayed past it). A refusal writes
   * a failed `token.create` row `{ subject, principal_type, rotation: true,
   * error }` before the throw, so the rotator stops with its cause on the
   * trail; `auth token`'s refusals write `{ error }` alone. Answers the
   * registration it judged, read ahead of the replaced token: one that still
   * stands at the mint was not deleted in between.
   */
  private assertRotationLive(
    s: UnlockedState,
    subject: string,
    principalType: TokenPrincipalType,
    previousJti: string | undefined,
  ): AgentRow | undefined {
    const detail = rotationDetail(subject, principalType);
    let agent: AgentRow | undefined;
    if (principalType === "agent") {
      try {
        agent = s.agentRegistry.assertActive(subject);
      } catch (err) {
        this.auditDenied(s, AuditEventType.TOKEN_CREATE, err, detail);
        throw err;
      }
    }
    if (previousJti === undefined) return agent;
    const previous = s.store.getIssuedToken(previousJti);
    if (
      s.store.isTokenRevoked(previousJti) ||
      (previous !== null && previous.revoked_at !== null)
    ) {
      const err = VaultError.tokenRevoked();
      this.auditDenied(s, AuditEventType.TOKEN_CREATE, err, detail);
      throw err;
    }
    return agent;
  }

  /**
   * Verify and decode a JWT token.
   */
  verifyToken(token: string): VaultApiToken {
    const s = this.assertUnlocked();

    // Opportunistic cleanup of expired revocation entries
    s.store.pruneExpiredTokens();

    const payload = this.verifyJwt(token);

    if (payload.vault_id !== s.vaultId) {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Token vault_id mismatch");
    }

    assertTokenHolds(s.store, payload.jti, payload.exp * 1000);

    return payload;
  }

  /**
   * Whether a token JTI has been revoked. A revocation whose token has expired
   * counts as none, pruned or not: the expiry refuses that token by itself.
   *
   * The stdio MCP transport verifies its launch token once, at construction —
   * there is no per-request re-verification as on the HTTP transport — so a
   * long-lived server needs a cheap way to re-consult the revocation store on
   * every call. Without it `harpoc auth revoke` could not restrain the server
   * its token launched.
   */
  isTokenRevoked(jti: string): boolean {
    const s = this.assertUnlocked();
    return s.store.isTokenRevoked(jti);
  }

  /**
   * Revoke a JWT token by JTI — registry-authoritative: the
   * issued-token registry supplies the token's expiry, so the denylist entry
   * lives exactly as long as the token it names, and a jti the registry does
   * not know is refused with `INVALID_INPUT` (an input check ahead of any
   * write; its failed row records a minted-shape jti alone). `verifyToken` prunes entries
   * whose `expires_at` has passed before it consults them; `createToken`
   * stores `expires_at = exp × 1000` and a token is accepted only while
   * `exp × 1000 > now`, so a still-valid token's entry is never pruned. A
   * repeat revocation is idempotent; an already-expired token is accepted
   * (its mirror stamps, its entry prunes).
   *
   * `caller` meets the governance assertion and is attribution besides: a
   * token-derived revocation — REST `DELETE /tokens/:jti`, and the Web UI
   * through it — names its principal on the `token.revoke` row. The trusted
   * local paths (`harpoc auth revoke`, the in-process SDK) pass none and keep
   * the NULL principal columns.
   */
  revokeToken(jti: string, caller?: CallerContext): void {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "revokeToken", AuditEventType.TOKEN_REVOKE);
    const issued = s.store.getIssuedToken(jti);
    if (!issued) {
      const minted = MINTED_JTI.test(jti);
      this.refuseAudited(
        s,
        AuditEventType.TOKEN_REVOKE,
        VaultError.invalidInput(
          minted
            ? `Unknown token jti: ${jti}`
            : "Unknown token jti (not a token id this vault mints; harpoc auth list shows the jti)",
        ),
        minted ? { jti } : {},
        caller,
      );
    }
    const refusal = { eventType: AuditEventType.TOKEN_REVOKE, detail: {} };
    this.writeUnderCaller(s, caller, refusal, () => {
      s.store.insertRevokedToken(jti, issued.expires_at);
      // History mirror; revoked_tokens stays the revocation truth verifyToken
      // consults.
      s.store.markIssuedTokenRevoked(jti, Date.now());

      s.auditLogger.log({
        eventType: AuditEventType.TOKEN_REVOKE,
        ...callerColumns(caller),
        detail: { jti, ...callerInterfaceDetail(caller) },
        sessionId: this.sessionId ?? undefined,
      });
    });
  }

  /**
   * List the claims metadata of issued tokens (v1.4 issued-token registry) —
   * never a JWT. Status is derived, not stored: a revocation stamp wins over
   * an elapsed expiry, so a token revoked before it lapsed reads `revoked`.
   *
   * Governance read: one `vault.read` row on success; the caller meets
   * the unscoped-token rule and attributes the row.
   */
  listIssuedTokens(
    filter?: { agent?: string; status?: IssuedTokenStatusFilter },
    caller?: CallerContext,
  ): IssuedToken[] {
    const s = this.assertUnlocked();
    this.assertUnscopedGovernanceCaller(s, caller, "listIssuedTokens", AuditEventType.VAULT_READ, {
      operation: "list_tokens",
    });

    let agentId: string | undefined;
    try {
      agentId =
        filter?.agent !== undefined ? s.agentRegistry.getByName(filter.agent).id : undefined;
    } catch (err) {
      this.refuseAudited(s, AuditEventType.VAULT_READ, err, { operation: "list_tokens" }, caller, {
        codes: REGISTRY_REFUSALS,
      });
    }
    const status = filter?.status ?? IssuedTokenStatus.ACTIVE;
    const now = Date.now();

    const tokens = s.store
      .listIssuedTokens(agentId !== undefined ? { agentId } : undefined)
      .map((row) => ({
        jti: row.jti,
        subject: row.subject,
        principal_type: row.principal_type,
        agent: row.agent_name,
        scope: row.scope,
        project: row.project,
        secrets: row.secrets,
        label: row.label,
        issued_at: row.issued_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        status:
          row.revoked_at !== null
            ? IssuedTokenStatus.REVOKED
            : row.expires_at <= now
              ? IssuedTokenStatus.EXPIRED
              : IssuedTokenStatus.ACTIVE,
      }))
      .filter((token) => status === "all" || token.status === status);

    this.auditVaultRead(s, caller, {
      operation: "list_tokens",
      status: closedFilter(status, TOKEN_STATUS_FILTERS),
      ...(filter?.agent !== undefined ? { agent: true } : {}),
      count: tokens.length,
    });
    return tokens;
  }

  // ---------------------------------------------------------------------------
  // Password change
  // ---------------------------------------------------------------------------

  /**
   * Change the master password, one turn of the lifecycle queue. The engine must still hold
   * the keys the call began under after each key derivation, before its key is used, and
   * again with no wait before a wrong old password's count and before the commit: a lock or
   * destroy called meanwhile, or a synchronous seal, ends it `VAULT_LOCKED` with nothing
   * written. A session write that fails after the commit seals the engine and erases (file
   * mode) the session file where it is the old session's or the new one's; a synchronous seal
   * that lands during a write that resolved leaves the call resolved and the new file erased.
   */
  async changePassword(oldPassword: string, newPassword: string): Promise<void> {
    this.validatePassword(newPassword);

    await this.runLifecycle(async () => {
      const s = this.assertUnlocked();

      // A wrong old password is a master-password guess — subject to the same
      // lockout as unlock() (shared counter: they are one guessing surface).
      try {
        this.checkLockout(s.store);
      } catch (err) {
        this.auditDenied(s, AuditEventType.VAULT_PASSWORD_CHANGE, err, {});
        throw err;
      }

      const salt = this.loadBase64Meta(s.store, "kdf_salt");
      const wrappedKek = this.loadBase64Meta(s.store, "wrapped_kek");
      const wrappedKekIv = this.loadBase64Meta(s.store, "wrapped_kek_iv");
      const wrappedKekTag = this.loadBase64Meta(s.store, "wrapped_kek_tag");

      let result: Awaited<ReturnType<typeof changePassword>>;
      try {
        result = await changePassword(
          oldPassword,
          newPassword,
          salt,
          wrappedKek,
          wrappedKekIv,
          wrappedKekTag,
          () => {
            if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
          },
        );
      } catch (err) {
        if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();
        // The KEK unwrap fails with ENCRYPTION_ERROR on a wrong old password —
        // map it to INVALID_PASSWORD and feed the lockout counter, as unlock does,
        // with no wait after the test above: no seal can part the count from its row.
        if (err instanceof VaultError && err.code === ErrorCode.ENCRYPTION_ERROR) {
          this.incrementLockout(s.store);
          const invalid = VaultError.invalidPassword();
          this.auditDenied(s, AuditEventType.VAULT_PASSWORD_CHANGE, invalid, {});
          throw invalid;
        }
        throw err;
      }
      if (!this.holdsCallKeys(s)) throw VaultError.vaultLocked();

      // Salt, wrapped-KEK triple, lockout reset and the audit row commit in one
      // transaction — a crash between the salt and wrapped-KEK writes would
      // otherwise leave them from different generations, bricking master-password
      // unlock for both the old and the new password.
      s.store.transaction(() => {
        s.store.setMeta("kdf_salt", Buffer.from(result.newSalt).toString("base64"));
        s.store.setMeta("wrapped_kek", Buffer.from(result.newWrappedKek).toString("base64"));
        s.store.setMeta("wrapped_kek_iv", Buffer.from(result.newWrappedKekIv).toString("base64"));
        s.store.setMeta("wrapped_kek_tag", Buffer.from(result.newWrappedKekTag).toString("base64"));

        // Successful re-auth clears the shared lockout counter, as unlock does.
        s.store.setMeta("failed_attempts", "0");

        // JWT and audit keys are unchanged — they're wrapped with KEK, not derived from master key

        s.auditLogger.log({
          eventType: AuditEventType.VAULT_PASSWORD_CHANGE,
          sessionId: this.sessionId ?? undefined,
        });
      });

      // Write new session with updated keys — fail closed, exactly as
      // initVault and unlock do. The salt and the wrapped-KEK triple are already
      // committed, so an engine whose new session could not be written must not
      // stay unlocked on keys no session file describes.
      const sessionId = generateUUIDv7();
      const ended = this.sessionId;
      const unwritten = (): VaultError =>
        VaultError.internalError(
          vaultText`the password is changed; the session could not be written`,
        );
      try {
        await this.writeNewSession(sessionId, () => {
          if (this.auditLogger !== s.auditLogger) throw unwritten();
        });
      } catch (err) {
        this.sealAfterFailedSessionWrite();
        await this.eraseSessionsById([sessionId, ended]);
        if (err instanceof VaultError) throw err;
        throw unwritten();
      }
      if (this.auditLogger !== s.auditLogger) await this.eraseSessionsById([sessionId]);
    });
  }

  // ---------------------------------------------------------------------------
  // Unlock key (deployment model B, M1)
  // ---------------------------------------------------------------------------

  /**
   * Enrol the unlock-key slot: wrap the KEK under a fresh random 256-bit key
   * and return the key — the caller writes it to its sealer and wipes it; the
   * vault never stores it. Only an engine unlocked by password in this
   * process may enrol. An existing slot is replaced (the enrolment is the
   * key's rotation; the old key stops unlocking). The rows and the
   * `vault.unlock_key.enroll` row commit in one transaction.
   */
  async enrollUnlockKey(): Promise<Uint8Array> {
    const s = this.assertUnlocked();
    this.assertUnlockedByPassword(s, AuditEventType.VAULT_UNLOCK_KEY_ENROLL);

    const slot = wrapKekWithUnlockKey(s.kek);
    try {
      s.store.transaction(() => {
        const replaced = s.store.getMeta("wrapped_kek_uk") !== undefined;
        this.storeWrappedKey(s.store, "wrapped_kek_uk", {
          ciphertext: slot.wrappedKekUk,
          iv: slot.wrappedKekUkIv,
          tag: slot.wrappedKekUkTag,
        });
        s.store.setMeta("unlock_key_enrolled_at", new Date().toISOString());
        s.auditLogger.log({
          eventType: AuditEventType.VAULT_UNLOCK_KEY_ENROLL,
          detail: { replaced },
          sessionId: this.sessionId ?? undefined,
        });
      });
    } catch (err) {
      wipeBuffer(slot.unlockKey);
      throw err;
    }
    return slot.unlockKey;
  }

  /**
   * Remove the unlock-key slot — the four rows and the
   * `vault.unlock_key.revoke` row in one transaction. Only an engine unlocked
   * by password in this process may revoke. An engine already unlocked by the
   * key keeps its keys until it locks or its session ends.
   */
  async revokeUnlockKey(): Promise<void> {
    const s = this.assertUnlocked();
    this.assertUnlockedByPassword(s, AuditEventType.VAULT_UNLOCK_KEY_REVOKE);

    const revoked = s.store.transaction(() => {
      if (s.store.getMeta("wrapped_kek_uk") === undefined) return false;
      for (const key of UNLOCK_KEY_META_KEYS) s.store.deleteMeta(key);
      s.auditLogger.log({
        eventType: AuditEventType.VAULT_UNLOCK_KEY_REVOKE,
        sessionId: this.sessionId ?? undefined,
      });
      return true;
    });
    if (!revoked) {
      const err = VaultError.unlockKeyNotEnrolled();
      this.auditDenied(s, AuditEventType.VAULT_UNLOCK_KEY_REVOKE, err, {});
      throw err;
    }
  }

  /**
   * Whether the unlock-key slot is enrolled, and since when. One `vault.read`
   * row, as the listings write: a presence read that touches no key.
   */
  async unlockKeyStatus(
    caller?: CallerContext,
  ): Promise<{ enrolled: boolean; enrolledAt?: string }> {
    const s = this.assertUnlocked();
    this.refuseEndedCaller(s, caller, AuditEventType.VAULT_READ, {
      operation: "unlock_key_status",
    });
    const enrolled = s.store.getMeta("wrapped_kek_uk") !== undefined;
    const enrolledAt = enrolled ? s.store.getMeta("unlock_key_enrolled_at") : undefined;
    this.auditVaultRead(s, caller, { operation: "unlock_key_status" });
    if (!enrolled) return { enrolled: false };
    return enrolledAt === undefined ? { enrolled: true } : { enrolled: true, enrolledAt };
  }

  /** The slot's administration needs this engine unlocked by password (design M1); a refusal is audited. */
  private assertUnlockedByPassword(s: UnlockedState, eventType: AuditEventType): void {
    if (this.unlockedBy === "password") return;
    const err = VaultError.unlockKeyPasswordRequired();
    this.auditDenied(s, eventType, err, {});
    throw err;
  }

  // ---------------------------------------------------------------------------
  // Backup
  // ---------------------------------------------------------------------------

  /**
   * A scheduled copy of the vault into `dir`, named for `at` (default now); a
   * `keep` that is no whole number of at least 1 is refused. Every run refuses
   * a directory that is a link or none (`assertUnlinkedDir`), judges the
   * directories above it, links resolved, held (`assertHeldDir`) and only then
   * the directory the links lead to owner-only (`assertOwnerOnlyDir`): read
   * earlier, it could be swapped from a directory above that is not held yet.
   * `label` names the directory in a refusal; the run writes into the resolved
   * directory and then removes the oldest other copies there so that at most
   * `keep` stay, the fresh one among them whatever its stamp.
   */
  async backupToDirectory(
    dir: string,
    options: { keep: number; label: string; signal?: AbortSignal; at?: Date },
  ): Promise<{ file: string }> {
    return await this.takeBackup({
      trigger: "schedule",
      dir,
      keep: options.keep,
      label: options.label,
      at: options.at ?? new Date(),
      signal: options.signal,
    });
  }

  /**
   * An attended copy of the vault to `file`, an absolute path whose name must
   * not exist and on win32 not end in a dot or a space. Its directory, resolved
   * through links, must be held from the root down (`heldVerdict`); on win32 it
   * must also be no link itself (`assertUnlinkedDir`) and, judged after that
   * walk, owner-only where its links lead (`assertOwnerOnlyDir`). The copy is
   * written into the resolved directory and nothing is pruned.
   */
  async backupToFile(
    file: string,
    options: { signal?: AbortSignal } = {},
  ): Promise<{ file: string }> {
    return await this.takeBackup({ trigger: "command", file, signal: options.signal });
  }

  private async takeBackup(
    run:
      | {
          trigger: "schedule";
          dir: string;
          keep: number;
          label: string;
          at: Date;
          signal: AbortSignal | undefined;
        }
      | { trigger: "command"; file: string; signal: AbortSignal | undefined },
  ): Promise<{ file: string }> {
    const s = this.assertUnlocked();
    const at = run.trigger === "schedule" ? run.at : new Date();
    if (run.trigger === "schedule" && !(Number.isInteger(run.keep) && run.keep >= 1)) {
      throw VaultError.invalidInput("backup: keep must be a whole number of at least 1");
    }
    if (Number.isNaN(at.getTime()) || parseBackupFileName(backupFileName(at)) === null) {
      throw VaultError.invalidInput("backup: the time is not a valid date");
    }
    if (run.trigger === "command" && !isAbsolute(run.file)) {
      throw VaultError.invalidInput("backup: the target is not an absolute path");
    }
    if (run.trigger === "command" && windowsDropsNameEnd(run.file)) {
      throw VaultError.invalidInput(
        "backup: the target's name ends in a dot or a space, which Windows drops when the file is opened",
      );
    }
    let final = run.trigger === "schedule" ? join(run.dir, backupFileName(at)) : run.file;
    if (run.trigger === "command") {
      let taken: boolean;
      try {
        taken = lstatSync(final, { throwIfNoEntry: false }) !== undefined;
      } catch {
        taken = false;
      }
      if (taken) {
        throw VaultError.invalidInput(
          `backup: ${final} exists; a backup is written to a new file only`,
        );
      }
    }
    const detail = { trigger: run.trigger, file: basename(final) };
    s.auditLogger.log({
      eventType: AuditEventType.VAULT_BACKUP,
      detail,
      sessionId: this.sessionId ?? undefined,
    });
    let target = dirname(final);
    const unwritten = (reason: string): VaultError =>
      new VaultError(ErrorCode.FILE_IO_ERROR, `could not write the backup (${reason})`);
    let tmp: string | undefined;
    try {
      if (run.trigger === "schedule") {
        assertUnlinkedDir(run.dir, run.label);
        try {
          target = await assertHeldDir(run.dir, run.label);
        } catch (err) {
          // A refused walk lets the directory's own refusal speak first.
          assertOwnerOnlyDir(run.dir, run.label);
          throw err;
        }
        assertOwnerOnlyDir(target, run.label);
        final = join(target, basename(final));
      } else {
        const win32 = process.platform === "win32";
        if (win32) assertUnlinkedDir(target, "backup");
        const real = realpathSync(target);
        if (!lstatSync(real).isDirectory()) throw unwritten("ENOTDIR");
        final = join(real, basename(final));
        const verdict = await heldVerdict(final);
        if (win32) assertOwnerOnlyDir(real, "backup");
        if (!verdict.held) {
          if (verdict.unread !== undefined) {
            throw VaultError.invalidInput(
              `backup: the access list of a directory on the target's path cannot be read (${verdict.unread})`,
            );
          }
          throw VaultError.invalidInput(
            "backup: a directory on the target's path can be changed by another account",
          );
        }
        target = real;
      }
      removeBackupTemps(target);
      const created = join(
        target,
        `${backupFileName(at)}.${Buffer.from(generateRandomBytes(6)).toString("hex")}.tmp`,
      );
      const fd = openSync(created, "wx", 0o600);
      tmp = created;
      try {
        fchmodSync(fd, 0o600);
        if (process.platform === "win32") restrictWindowsAclToVaultAccounts(created);
      } finally {
        closeSync(fd);
      }
      await takeVaultCopy(
        { dbPath: this.options.dbPath, tmpPath: created, slotKeys: UNLOCK_KEY_META_KEYS },
        { signal: run.signal },
      );
      if (
        backupSideNames(created).some(
          (side) => lstatSync(side, { throwIfNoEntry: false }) !== undefined,
        )
      ) {
        throw unwritten("a journal file was left beside the copy");
      }
      let closed: boolean;
      if (process.platform === "win32") {
        closed = holdsOnlyVaultAccounts(listWindowsAclSync(created));
      } else {
        const stat = lstatSync(created);
        closed = stat.isFile() && stat.uid === process.geteuid?.() && (stat.mode & 0o077) === 0;
      }
      if (!closed) throw unwritten("the copy is not closed to other accounts");
      const flush = openSync(created, "r+");
      try {
        fsyncSync(flush);
      } finally {
        closeSync(flush);
      }
      linkSync(created, final);
      unlinkSync(created);
      tmp = undefined;
      if (run.trigger === "schedule") pruneBackups(target, run.keep, basename(final));
      return { file: final };
    } catch (err) {
      if (tmp !== undefined) {
        for (const left of [tmp, ...backupSideNames(tmp)]) {
          try {
            unlinkSync(left);
          } catch {
            // The run ends with its first error; the next run removes the file.
          }
        }
      }
      const failure = err instanceof VaultError ? err : unwritten(aclFailureReason(err));
      try {
        this.auditDenied(s, AuditEventType.VAULT_BACKUP, failure, detail);
      } catch {
        // A failed row that cannot be written leaves the run's own error to the caller.
      }
      throw failure;
    }
  }

  // ---------------------------------------------------------------------------
  // The Harpoc CA (deployment model B, M4(ii))
  // ---------------------------------------------------------------------------

  /**
   * Store a CA of the egress proxy as a project-less vault-managed certificate —
   * the primary as `secret://harpoc-ca`, with `classical` the classical one beside
   * it as `secret://harpoc-ca-classical` — through `importCertificate`'s one
   * transaction (the secret and its `secret.create` row, the certificate row, the
   * ACTIVE transition and the `cert.issue` row, `action: "proxy_ca_init"`, a
   * classical CA's with `classical: true`): the intermediate's key KEK-encrypted,
   * the intermediate as `certificate_pem`, the root as `chain_pem`, never
   * auto-renewed. The three are checked before anything changes, a classical CA's
   * against the stored primary too. A CA of its kind already stored refuses
   * `DUPLICATE_SECRET` unless `force`, which revokes it (its `secret.revoke` row)
   * before the new one is imported, so a failed import leaves none; the call's keys
   * are tested before the revoke, so a seal that has landed revokes nothing. The
   * revoke of a primary takes the classical CA with it (`revokeSecret`); a classical
   * CA whose primary is already gone meets no such revoke and is revoked here. A
   * secret that holds the name of the CA and is none — for the primary's name one that
   * the `proxy_ca` row does not name, a CA whose row is lost among them — refuses
   * `DUPLICATE_SECRET`, `force` or not: a creation never revokes it.
   * Every refusal is a failed `cert.issue` row. The host list — the proxy's CONNECT
   * set in both modes — is the CA's `vault_meta` row, written in the certificate
   * row's transaction and named in the `cert.issue` row (`hosts`, `unconstrained`).
   */
  async createProxyCa(input: CreateProxyCaInput): Promise<ProxyCaCreated> {
    try {
      const s = this.assertUnlocked();
      const ca = input.classical === true ? CLASSICAL_CA : PRIMARY_CA;
      const kindDetail = ca === CLASSICAL_CA ? { classical: true } : {};
      let secretId: string | undefined;
      try {
        const { cert, root, keyAlgorithm, keyClass } = proxyCaCertificatesOf(ca, input);
        const hosts = [...input.hosts];
        if (hosts.length === 0 || !hosts.every((host) => typeof host === "string" && host !== "")) {
          throw VaultError.invalidInput(ca.needsHosts);
        }
        const unconstrained = input.unconstrained === true;
        const primary = await this.findProxyCaSecret(s);
        const nameHeld =
          ca === CLASSICAL_CA
            ? await s.secretManager.hasActiveSecret(CLASSICAL_CA.name)
            : primary !== undefined;
        this.assertCallKeys(s);
        let besideId: string | undefined;
        if (ca === CLASSICAL_CA) {
          if (primary === undefined) throw VaultError.proxyClassicalCaNotConfigured("no-primary");
          const row = proxyCaRowOf(s.store, primary);
          const beside = livePrimaryCa(primary.id, row, s.store.getMeta(PRIMARY_CA.key));
          assertClassicalCaBeside({ cert, keyAlgorithm, hosts, unconstrained }, beside);
          besideId = primary.id;
        }
        let existing: Secret | undefined;
        if (ca === CLASSICAL_CA) existing = classicalCaSecret(s.store);
        else if (primary !== undefined && isPrimaryCa(s.store, primary.id)) existing = primary;
        if (existing !== undefined) {
          secretId = existing.id;
          if (input.force !== true) {
            throw ca === CLASSICAL_CA
              ? VaultError.proxyClassicalCaExists()
              : VaultError.proxyCaExists();
          }
        } else if (nameHeld) {
          throw new VaultError(ErrorCode.DUPLICATE_SECRET, ca.nameHeld);
        }
        let replaced = existing !== undefined;
        let classicalRevoked = false;
        if (ca === CLASSICAL_CA) {
          replaced &&= this.revokeClassicalCa(s);
        } else {
          classicalRevoked = s.store.transaction(
            () =>
              liveSecretNamedBy(s.store, PRIMARY_CA) === undefined &&
              this.revokeClassicalCa(s, undefined, { reason: "primary_revoked" }),
          );
          if (
            existing !== undefined &&
            (await this.revokeWithClassicalCa(PROXY_CA_HANDLE, undefined, true))
          ) {
            classicalRevoked = true;
          }
        }
        secretId = undefined;
        const { handle } = await this.doImportCertificate(
          s,
          ca.name,
          input.keyPem,
          { certificatePem: input.certPem, chainPem: input.rootPem, autoRenew: false },
          undefined,
          undefined,
          {
            action: PROXY_CA_ACTION,
            detail: { hosts, unconstrained, ...kindDetail },
            onCommit: (id) => {
              // A primary revoked while the import waited took no classical CA with it: this
              // one was not stored yet.
              if (besideId !== undefined && !isLiveSecret(s.store.getSecret(besideId))) {
                throw VaultError.proxyClassicalCaNotConfigured("no-primary");
              }
              const meta: ProxyCaMeta = {
                secret_id: id,
                hosts,
                unconstrained,
                primary_id: besideId,
              };
              s.store.setMeta(ca.key, JSON.stringify(meta));
            },
          },
        );
        return {
          handle,
          hosts,
          unconstrained,
          notAfter: cert.validToDate.getTime(),
          fingerprint256: cert.fingerprint256,
          rootNotAfter: root.validToDate.getTime(),
          rootFingerprint256: root.fingerprint256,
          keyAlgorithm,
          keyClass,
          replaced,
          classicalRevoked,
        };
      } catch (err) {
        this.auditDenied(
          s,
          AuditEventType.CERT_ISSUE,
          err,
          { handle: ca.handle, action: PROXY_CA_ACTION, ...kindDetail },
          secretId,
        );
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the proxy CA creation failed unexpectedly`);
    }
  }

  /**
   * What `harpoc proxy ca init --classical` asks before it makes a CA: the hosts,
   * the constraint mode and the end of the stored primary, with one `secret.read`
   * row (`config: "certificate_pem"`). A primary that takes no classical CA — none,
   * an ended one, one that is not ML-DSA-65, one that `proxyCaStatus` refuses — and
   * `days` it does not leave room for refuse here, each with the failed
   * `cert.issue` row of a classical creation that `createProxyCa` refuses, since no
   * creation follows; `days` that are no whole number of at least 1 refuse before
   * any state is read, in `createCa`'s words and with no row. The classical CA is
   * never read: one that does not parse must not stop its own replacement.
   */
  async planClassicalProxyCa(input?: { days?: number }): Promise<ProxyClassicalCaPlan> {
    try {
      const days = input?.days;
      if (days !== undefined && (!Number.isInteger(days) || days < 1)) {
        throw VaultError.invalidInput("CA validity must be a whole number of days, at least 1");
      }
      const s = this.assertUnlocked();
      let primary: StoredProxyCa;
      try {
        const secret = await this.findProxyCaSecret(s);
        if (secret === undefined) throw VaultError.proxyClassicalCaNotConfigured("no-primary");
        const row = proxyCaRowOf(s.store, secret);
        primary = livePrimaryCa(secret.id, row, s.store.getMeta(PRIMARY_CA.key));
        parseStoredCa(PRIMARY_CA, primary.rootPem, "root certificate");
        assertPrimaryTakesClassicalCa(primary);
        if (days !== undefined) assertClassicalCaDays(days, primary);
      } catch (err) {
        this.auditDenied(s, AuditEventType.CERT_ISSUE, err, {
          handle: CLASSICAL_CA.handle,
          action: PROXY_CA_ACTION,
          classical: true,
        });
        throw err;
      }
      this.auditConfigRead(s, primary.secret_id, undefined, { config: "certificate_pem" });
      const { hosts, unconstrained, notAfter } = primary;
      return { hosts, unconstrained, primaryNotAfter: notAfter };
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the proxy CA read failed unexpectedly`);
    }
  }

  /**
   * The CA for `server start --proxy`: null when the vault holds none (one
   * `vault.read` row, `found: false`); otherwise the intermediate, its
   * decrypted key as the PEM's bytes (the caller zero-fills them after
   * parsing — never a string here) and the root, and the stored host list
   * (a live CA without it refuses — fail
   * closed), read once per daemon start with one `secret.read` row (`config:
   * "certificate_private_key"`, `getCertificatePrivateKey`'s shape) — never one
   * per leaf. A `harpoc-ca` that is no vault-managed CA refuses
   * `CERT_NOT_CONFIGURED`, an expired one `CERT_EXPIRED`, a stored certificate
   * that does not parse `CERT_INVALID`, each with a failed row before the key is
   * decrypted. The key never reaches a log line, a row or a reply.
   *
   * With `classical` the served primary carries the classical CA too, read
   * behind it with a row of its own (`loadClassicalCa`): one that is absent, not
   * the primary's or ended is a state beside the served primary, no refusal.
   */
  async loadProxyCa(options?: { classical?: boolean }): Promise<ProxyCaMaterial | null> {
    try {
      const s = this.assertUnlocked();
      const secret = await this.findProxyCaSecret(s);
      if (secret === undefined) {
        this.auditVaultRead(s, undefined, { operation: PRIMARY_CA.key, found: false });
        return null;
      }
      const row = proxyCaRowOf(s.store, secret);
      let primary: StoredProxyCa;
      try {
        primary = livePrimaryCa(secret.id, row, s.store.getMeta(PRIMARY_CA.key));
      } catch (err) {
        this.auditDenied(
          s,
          AuditEventType.SECRET_READ,
          err,
          { config: "certificate_private_key" },
          secret.id,
        );
        throw err;
      }
      const keyPem = this.readProxyCaKey(s, primary);
      try {
        return {
          certPem: primary.certPem,
          keyPem,
          rootPem: primary.rootPem,
          hosts: primary.hosts,
          unconstrained: primary.unconstrained,
          keyAlgorithm: primary.keyAlgorithm,
          notAfter: primary.notAfter,
          fingerprint256: primary.cert.fingerprint256,
          ...(options?.classical === true ? { classical: this.loadClassicalCa(s, primary) } : {}),
        };
      } catch (err) {
        wipeBuffer(keyPem);
        throw err;
      }
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the proxy CA read failed unexpectedly`);
    }
  }

  private readProxyCaKey(s: UnlockedState, stored: StoredProxyCa): Buffer {
    const key = decrypt(
      s.kek,
      stored.row.private_key_encrypted,
      stored.row.private_key_iv,
      stored.row.private_key_tag,
      AAD_CERT_PRIVATE_KEY(stored.secret_id),
    );
    try {
      this.auditConfigRead(s, stored.secret_id, undefined, { config: "certificate_private_key" });
    } catch (err) {
      wipeBuffer(key);
      throw err;
    }
    return Buffer.from(key.buffer, key.byteOffset, key.byteLength);
  }

  /**
   * The classical CA beside a primary that is live and has passed the load's judgement. One that
   * is stored and not that primary's (one that another process has stored since the primary was
   * read among them), or does not parse, is `none` as an absent one is — one
   * `vault.read` row, `found: false`, its key left sealed; an ended one writes the failed
   * `CERT_EXPIRED` row of its read.
   */
  private loadClassicalCa(s: UnlockedState, primary: StoredProxyCa): ProxyClassicalCa {
    const none = (): ProxyClassicalCa => {
      this.auditVaultRead(s, undefined, { operation: CLASSICAL_CA.key, found: false });
      return { state: "none" };
    };
    const secret = classicalCaSecret(s.store);
    if (secret === undefined) return none();
    const row = proxyCaRowOf(s.store, secret);
    const rawMeta = s.store.getMeta(CLASSICAL_CA.key);
    let stored: StoredProxyCa;
    try {
      stored = storedProxyCa(CLASSICAL_CA, proxyCaRecordOf(CLASSICAL_CA, secret.id, row, rawMeta));
      parseStoredCa(CLASSICAL_CA, stored.rootPem, "root certificate");
    } catch {
      return none();
    }
    const { keyAlgorithm, notAfter } = stored;
    const state = classicalCaState(stored, primary);
    if (state === "not-served") return none();
    if (state === "expired") {
      this.auditDenied(
        s,
        AuditEventType.SECRET_READ,
        VaultError.certExpired(),
        { config: "certificate_private_key" },
        secret.id,
      );
      return { state, keyAlgorithm, notAfter };
    }
    return {
      state,
      certPem: stored.certPem,
      keyPem: this.readProxyCaKey(s, stored),
      rootPem: stored.rootPem,
      keyAlgorithm,
      notAfter,
      fingerprint256: stored.cert.fingerprint256,
    };
  }

  /**
   * The trust anchor for `harpoc proxy ca export` — the root, stored as the
   * certificate's chain, the primary's or with `classical` the classical CA's —
   * or null when the vault holds no such CA (one `vault.read`
   * row, `found: false`): a read of the stored chain with one `secret.read`
   * row (`config: "certificate_pem"`, `getCertificatePem`'s shape); a
   * `harpoc-ca` that the `proxy_ca` row does not name or that holds no root
   * refuses `CERT_NOT_CONFIGURED`, a stored root that does not parse
   * `CERT_INVALID`, each with its one failed row. A secret the row does not
   * name takes certificate updates, so its chain is no root to trust.
   */
  async proxyCaCertificate(options?: { classical?: boolean }): Promise<ProxyCaCertificate | null> {
    try {
      const s = this.assertUnlocked();
      const ca = options?.classical === true ? CLASSICAL_CA : PRIMARY_CA;
      const secret =
        ca === CLASSICAL_CA ? classicalCaSecret(s.store) : await this.findProxyCaSecret(s);
      if (secret === undefined) {
        this.auditVaultRead(s, undefined, { operation: ca.key, found: false });
        return null;
      }
      let rootPem: string;
      let root: X509Certificate;
      try {
        const pem = proxyCaRowOf(s.store, secret)?.chain_pem ?? null;
        if (pem === null || !isCaOfKind(s.store, ca, secret.id)) {
          throw VaultError.certNotConfigured(ca.handle);
        }
        rootPem = pem;
        root = parseStoredCa(ca, rootPem, "root certificate");
      } catch (err) {
        this.auditDenied(
          s,
          AuditEventType.SECRET_READ,
          err,
          { config: "certificate_pem" },
          secret.id,
        );
        throw err;
      }
      this.auditConfigRead(s, secret.id, undefined, { config: "certificate_pem" });
      return {
        handle: ca.handle,
        certPem: rootPem,
        notBefore: root.validFromDate.getTime(),
        notAfter: root.validToDate.getTime(),
        fingerprint256: root.fingerprint256,
      };
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the proxy CA read failed unexpectedly`);
    }
  }

  /**
   * Every stored CA for `harpoc proxy ca status`, the primary first, from public
   * material alone: one `secret.read` row a CA (`config: "certificate_pem"`), or
   * one `vault.read` row (`found: false`) and no entry where none is stored. An
   * ended CA is a state; a stored one that a load refuses for another reason
   * (`CERT_NOT_CONFIGURED`, `CERT_INVALID`), a classical one that does not parse
   * and a root that does not refuse the read with that CA's one failed row.
   */
  async proxyCaStatus(): Promise<ProxyCaStatus[]> {
    try {
      const s = this.assertUnlocked();
      const primarySecret = await this.findProxyCaSecret(s);
      const classicalSecret = classicalCaSecret(s.store);
      const primary = primarySecret && this.readStoredProxyCa(s, PRIMARY_CA, primarySecret);
      const classical = classicalSecret && this.readStoredProxyCa(s, CLASSICAL_CA, classicalSecret);
      if (primary === undefined && classical === undefined) {
        this.auditVaultRead(s, undefined, { operation: "proxy_ca_status", found: false });
        return [];
      }
      const statuses: ProxyCaStatus[] = [];
      if (primary !== undefined) {
        const state = primary.stored.notAfter <= Date.now() ? "expired" : "live";
        statuses.push(proxyCaStatusOf(PRIMARY_CA, primary, state));
      }
      if (classical !== undefined) {
        const state = classicalCaState(classical.stored, primary?.stored);
        statuses.push(proxyCaStatusOf(CLASSICAL_CA, classical, state));
      }
      for (const secret of [primarySecret, classicalSecret]) {
        if (secret !== undefined) {
          this.auditConfigRead(s, secret.id, undefined, { config: "certificate_pem" });
        }
      }
      return statuses;
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.internalError(vaultText`the proxy CA read failed unexpectedly`);
    }
  }

  private readStoredProxyCa(
    s: UnlockedState,
    ca: ProxyCaKind,
    secret: Secret,
  ): { stored: StoredProxyCa; root: X509Certificate } {
    const row = proxyCaRowOf(s.store, secret);
    try {
      const record = proxyCaRecordOf(ca, secret.id, row, s.store.getMeta(ca.key));
      const stored = storedProxyCa(ca, record);
      return { stored, root: parseStoredCa(ca, stored.rootPem, "root certificate") };
    } catch (err) {
      this.auditDenied(
        s,
        AuditEventType.SECRET_READ,
        err,
        { config: "certificate_pem" },
        secret.id,
      );
      throw err;
    }
  }

  /** The live `harpoc-ca` secret, or undefined: a revoked one is no CA. */
  private async findProxyCaSecret(s: UnlockedState): Promise<Secret | undefined> {
    const matches = await s.secretManager.findByHandle(PROXY_CA_HANDLE);
    return matches.find(isLiveSecret);
  }

  /**
   * Resolve a secret handle to its internal UUID. A failed resolution is
   * audited as a failed row under `eventType` — `secret.read { handle }` by
   * default, the row `getSecretInfo` writes for an unknown handle, so a probe
   * through a route that resolves before an id-addressed call leaves the trace
   * a probe through the secrets routes leaves; a route whose
   * semantics are not a read passes its own event type so the
   * probe lands where an operator filtering that route's events will see it.
   * An ambiguous handle is concealed for a grantless token caller
   * (concealHandleError).
   */
  async resolveSecretId(
    handle: string,
    caller?: CallerContext,
    eventType: AuditEventType = AuditEventType.SECRET_READ,
  ): Promise<string> {
    const s = this.assertUnlocked();
    let secret: Secret;
    try {
      secret = await s.secretManager.resolveHandle(handle);
    } catch (err) {
      this.assertCallKeys(s);
      this.refuseEndedCaller(s, caller, eventType, { handle });
      this.auditDenied(s, eventType, err, { handle }, undefined, caller);
      throw await this.concealHandleError(s, err, handle, caller);
    }
    this.assertCallKeys(s);
    this.refuseEndedCaller(s, caller, eventType, { handle }, secret.id);
    return secret.id;
  }

  // ---------------------------------------------------------------------------
  // Private: state management
  // ---------------------------------------------------------------------------

  /**
   * The success row of a per-secret configuration read —
   * the row `getSecretInfo` writes, with the read's `config` kind in the
   * detail: unconditional, so the trusted local path leaves the same
   * NULL-principal trace it leaves for `harpoc secret info`. The detail is
   * the read's own denial detail minus `required_permission` and `error`.
   */
  private auditConfigRead(
    s: UnlockedState,
    secretId: string,
    caller: CallerContext | undefined,
    detail: Record<string, unknown>,
  ): void {
    s.auditLogger.log({
      eventType: AuditEventType.SECRET_READ,
      secretId,
      ...callerColumns(caller),
      detail: { ...detail, ...callerInterfaceDetail(caller) },
      sessionId: this.sessionId ?? undefined,
    });
  }

  private auditVaultRead(
    s: UnlockedState,
    caller: CallerContext | undefined,
    detail: Record<string, unknown>,
  ): void {
    s.auditLogger.log({
      eventType: AuditEventType.VAULT_READ,
      ...callerColumns(caller),
      detail: { ...detail, ...callerInterfaceDetail(caller) },
      sessionId: this.sessionId ?? undefined,
    });
  }

  /**
   * The existence rule applied to an ambiguous handle: a
   * bare name that resolves to more than one secret answered AMBIGUOUS_HANDLE
   * to any caller — for a token caller holding none of read/list/admin on any
   * candidate, that 409 said "two or more secrets of this name exist" where
   * an unknown name says nothing. Such a caller now reads the byte-identical
   * SECRET_NOT_FOUND; the audit row written beside it keeps the true code.
   * Every other caller — a candidate's grant holder, an admin-scoped user
   * token, the trusted path — keeps the 409 it can act on.
   */
  private async concealHandleError(
    s: UnlockedState,
    err: unknown,
    handle: string,
    caller: CallerContext | undefined,
    fallback: (err: unknown) => VaultError = () =>
      VaultError.internalError("the operation failed unexpectedly"),
  ): Promise<VaultError> {
    if (!(err instanceof VaultError)) return fallback(err);
    if (err.code !== ErrorCode.AMBIGUOUS_HANDLE) return err;
    if (!caller || isAdminUserCaller(caller)) return err;
    try {
      const principals = this.callerPrincipals(caller);
      for (const candidate of await s.secretManager.findByHandle(handle)) {
        const held = s.policyEngine.grantedPermissions(candidate.id, principals);
        if (held.has("read") || held.has("list") || held.has("admin")) return err;
      }
    } catch (lookupErr) {
      return lookupErr instanceof VaultError ? lookupErr : fallback(lookupErr);
    }
    return VaultError.secretNotFound(handle);
  }

  /**
   * Audit a denied operation (`success: false`, error code in detail) without
   * altering the thrown error. Denied access must be as visible in the trail
   * as granted access — a scoped token probing revoked/expired secrets is
   * exactly what the audit trail exists to catch. A use hands its attribution
   * from its policy's read on, which names the same caller and adds the use's
   * mark and the policy's `pq_key_exchange`.
   */
  private auditDenied(
    s: UnlockedState,
    eventType: AuditEventType,
    err: unknown,
    detail: Record<string, unknown>,
    secretId?: string,
    caller?: CallerContext,
    attribution?: AuditAttribution,
  ): void {
    const code = errorCodeOf(err);
    s.auditLogger.log(
      withAttribution(
        {
          eventType,
          secretId,
          ...callerColumns(caller),
          detail: { ...detail, error: code, ...callerInterfaceDetail(caller) },
          success: false,
          sessionId: this.sessionId ?? undefined,
        },
        attribution,
      ),
    );
  }

  private refuseAudited(
    s: UnlockedState,
    eventType: AuditEventType,
    err: unknown,
    detail: Record<string, unknown>,
    caller: CallerContext | undefined,
    options: { secretId?: string; codes?: ReadonlySet<string> } = {},
  ): never {
    if (options.codes === undefined || (err instanceof VaultError && options.codes.has(err.code))) {
      this.auditDenied(s, eventType, err, detail, options.secretId, caller);
    }
    throw err;
  }

  private netAnswer(
    s: UnlockedState,
    err: unknown,
    detail: Record<string, unknown>,
    secretId: string | undefined,
    caller: CallerContext | undefined,
    words: VaultText,
    eventType: AuditEventType = AuditEventType.SECRET_USE,
    attribution?: AuditAttribution,
  ): VaultError {
    if (isRecordedRefusal(err)) return err;
    try {
      this.auditDenied(s, eventType, err, detail, secretId, caller, attribution);
      return VaultError.internalError(words);
    } catch (auditErr) {
      return auditErr instanceof VaultError
        ? auditErr
        : VaultError.internalError(vaultText`the audit write failed unexpectedly`);
    }
  }

  /**
   * Every secret the caller may enumerate, keyed by internal id — the join
   * table the row-shaped expiry accessors project through. Same filter as
   * `listSecrets`: a secret is listed only when a grant to one of the
   * caller's principals carries `list` or `admin` (a secret
   * with no rows is listed to no token caller), silent, and an absent caller
   * (trusted local path) — or an admin-scoped user-type token, exempt since
   * v1.4.1 — sees everything.
   *
   * Certificate and OAuth rows are keyed by secret id and carry no handle or
   * name, so the metadata has to come from here; a missing entry means the
   * caller may not enumerate that secret and the row is dropped.
   */
  private secretInfoById(s: UnlockedState, caller?: CallerContext): Map<string, SecretInfo> {
    const { listable } = this.listableEntries(s, undefined, caller);
    return new Map(listable.map((entry) => [entry.id, entry.info]));
  }

  private listableEntries(
    s: UnlockedState,
    project: string | undefined,
    caller: CallerContext | undefined,
  ): { entries: SecretListEntry[]; listable: SecretListEntry[] } {
    const entries = s.secretManager.listSecretsWithIds(project);
    if (!caller || isAdminUserCaller(caller)) return { entries, listable: entries };
    const permitted = s.policyEngine.filterPermitted(
      entries.map((entry) => entry.id),
      this.callerPrincipals(caller),
      "list",
    );
    return { entries, listable: entries.filter((entry) => permitted.has(entry.id)) };
  }

  /**
   * The identities a caller acts under: the token subject under its issued
   * principal type, plus the derived project principal when the token is
   * project-scoped (a grant to `(project, api)` covers every token issued
   * `--project api`). Single source for the point check and the enumeration
   * filter — two derivations of "who is this caller" would eventually let a
   * listing show what a gate denies, or the reverse.
   */
  private callerPrincipals(caller: CallerContext): PolicyPrincipal[] {
    const principals: PolicyPrincipal[] = [
      { type: caller.principal_type, id: caller.principal_id },
    ];
    if (caller.project !== undefined) {
      principals.push({ type: PrincipalType.PROJECT, id: caller.project });
    }
    return principals;
  }

  /**
   * The caller's step: whether the caller a call was admitted with still holds.
   * A token is read as the door reads it (`TOKEN_REVOKED`, `TOKEN_EXPIRED`) —
   * not its registry row, nor its agent's status: a deactivation and a deletion
   * revoke every live token in their own transaction. A caller the egress proxy
   * or an agent socket admitted without a token meets the registry gate that
   * admitted it (`AGENT_NOT_FOUND`, `AGENT_INACTIVE`); any other caller, and
   * none, passes. Every judgement asks it ahead of its other refusals, and
   * every transaction a caller's write opens ahead of the write; a value path
   * asks it again behind its value's wait. It writes no row: outside a
   * transaction the site does (`refuseEndedCaller`, `judgeCaller`), inside one
   * the method's `catch`, once it has rolled back.
   */
  private assertCallerHolds(s: UnlockedState, caller: CallerContext | undefined): void {
    if (!caller) return;
    if (caller.token_id !== undefined) {
      assertTokenHolds(s.store, caller.token_id, caller.token_expires_at);
    } else if (isProxySocketCaller(caller) || isAgentSocketCaller(caller)) {
      s.agentRegistry.assertActive(caller.principal_id);
    }
  }

  /** `assertCallerHolds` outside a transaction, its refusal the site's own failed row. */
  private refuseEndedCaller(
    s: UnlockedState,
    caller: CallerContext | undefined,
    eventType: AuditEventType,
    detail: Record<string, unknown>,
    secretId?: string,
    attribution?: AuditAttribution,
  ): void {
    try {
      this.assertCallerHolds(s, caller);
    } catch (err) {
      if (err instanceof VaultError) {
        this.auditDenied(s, eventType, err, detail, secretId, caller, attribution);
      }
      throw err;
    }
  }

  /**
   * The transaction of a caller's write in a method without a net of its own:
   * `assertCallerHolds` its first statement, exact against another process, and
   * a refusal there one failed row once the write has rolled back.
   */
  private writeUnderCaller<T>(
    s: UnlockedState,
    caller: CallerContext | undefined,
    refusal: { eventType: AuditEventType; detail: Record<string, unknown>; secretId?: string },
    write: () => T,
  ): T {
    let holds = false;
    try {
      return s.store.transaction(() => {
        this.assertCallerHolds(s, caller);
        holds = true;
        return write();
      });
    } catch (err) {
      if (!holds && err instanceof VaultError) {
        this.auditDenied(s, refusal.eventType, err, refusal.detail, refusal.secretId, caller);
      }
      throw err;
    }
  }

  /**
   * Per-secret access-policy enforcement on an already-resolved secret
   * (thesis §4.7). Explicit-grant: a token-derived caller
   * needs a matching, unexpired grant — checked against the caller's
   * principal set (the token subject under its issued principal type, plus a
   * derived project principal when the token is project-scoped; `admin`
   * implies every permission) — and a secret without policy rows is reachable
   * by no such caller. An absent caller is the trusted local path (thesis
   * §4.7) and is never checked. Since v1.4.1 there is one further exempt class: an
   * admin-scoped user-type token, the operator's own proxy, passes without a
   * per-secret grant — agent- and tool-type callers stay gated whatever their
   * token scope.
   * Denials are audited under the operation's event type with the requesting
   * principal before anything is decrypted, injected or mutated — always as
   * `ACCESS_DENIED` with the real secret id. What the caller is told follows
   * the existence rule: holding none of `read`/`list`/`admin` on the secret it gets
   * `SECRET_NOT_FOUND` naming `handle`, byte-identical to the unknown-handle
   * refusal, so a right name and a wrong one are indistinguishable on the
   * wire — except on a policy-write (`admin`) check, which stays
   * `ACCESS_DENIED` so the matrix editor's `harpoc policy grant …` remedy
   * survives; a caller that may already know the secret exists (it holds
   * `read` or `list`) is told which permission it lacks.
   */
  private checkResolvedCallerPolicy(
    s: UnlockedState,
    secretId: string,
    caller: CallerContext | undefined,
    permission: Permission,
    eventType: AuditEventType,
    detail: Record<string, unknown>,
    handle: string | undefined,
    attribution?: AuditAttribution,
  ): void {
    const refusal = this.grantRefusal(s, secretId, caller, permission, handle);
    if (refusal === undefined) return;
    this.refuseCaller(s, refusal, eventType, detail, secretId, caller, attribution);
  }

  /** `checkResolvedCallerPolicy`'s judgement, its row and its throw left to the site. */
  private grantRefusal(
    s: UnlockedState,
    secretId: string,
    caller: CallerContext | undefined,
    permission: Permission,
    handle: string | undefined,
  ): CallerRefusal | undefined {
    if (!caller) return undefined;
    // Since v1.4.1 an admin-scoped user-type token is the operator's proxy —
    // exempt from per-secret rows, still bound by 3-dim token scope upstream.
    if (isAdminUserCaller(caller)) return undefined;

    const held = s.policyEngine.grantedPermissions(secretId, this.callerPrincipals(caller));
    if (held.has("admin") || held.has(permission)) return undefined;

    const concealed = permission !== "admin" && !held.has("read") && !held.has("list");
    return {
      answer: concealed
        ? VaultError.secretNotFound(handle)
        : VaultError.accessDenied(`Principal lacks '${permission}' permission on this secret`),
      row: { required_permission: permission, error: ErrorCode.ACCESS_DENIED },
    };
  }

  /** A judgement's refusal: its one failed row, then its answer. */
  private refuseCaller(
    s: UnlockedState,
    refusal: CallerRefusal,
    eventType: AuditEventType,
    detail: Record<string, unknown>,
    secretId: string,
    caller: CallerContext | undefined,
    attribution?: AuditAttribution,
  ): never {
    s.auditLogger.log(
      withAttribution(
        {
          eventType,
          secretId,
          ...callerColumns(caller),
          detail: { ...detail, ...refusal.row, ...callerInterfaceDetail(caller) },
          success: false,
          sessionId: this.sessionId ?? undefined,
        },
        attribution,
      ),
    );
    throw refusal.answer;
  }

  /**
   * The whole judgement of a caller on a secret, its row left to the site: whether
   * the caller still holds, then the grant. A site that asks both in one breath
   * asks through here or `judgeCaller`, so that none asks the grant without the
   * step. Two kinds of site ask them apart: one with a refusal of its own between
   * the two, and the four whose `catch` ends the secret's MCP connection for a
   * denied grant, which an ended caller must not reach. `onHolds` runs between the
   * two: what comes behind it, a refusal or a fault of the read, is the grant's.
   */
  private callerRefusal(
    s: UnlockedState,
    secretId: string,
    caller: CallerContext | undefined,
    permission: Permission,
    handle: string | undefined,
    onHolds?: () => void,
  ): CallerRefusal | undefined {
    try {
      this.assertCallerHolds(s, caller);
    } catch (err) {
      if (!(err instanceof VaultError)) throw err;
      return { answer: err, row: { error: err.code } };
    }
    onHolds?.();
    return this.grantRefusal(s, secretId, caller, permission, handle);
  }

  /** `callerRefusal` with the site's own failed row. */
  private judgeCaller(
    s: UnlockedState,
    secretId: string,
    caller: CallerContext | undefined,
    permission: Permission,
    eventType: AuditEventType,
    detail: Record<string, unknown>,
    handle: string | undefined,
  ): void {
    const refusal = this.callerRefusal(s, secretId, caller, permission, handle);
    if (refusal === undefined) return;
    this.refuseCaller(s, refusal, eventType, detail, secretId, caller);
  }

  /**
   * The judgement a use, a bootstrap, a proxied resolve and a signature ask
   * again behind their value's wait, behind the seal's test, with their own
   * denial's detail and, through `attribution`, their use's mark. It answers in
   * the same turn, so that nothing comes between the answer and the act:
   * `undefined` where the caller may go on, else what to throw, once a denied
   * grant, or a fault of its read, has ended the secret's MCP connection as at
   * the first judgement; the caller's own half ends nothing. A fault leaves as it
   * came: a `VaultError`'s row is written here, since each net takes it as
   * written, any other's by the net.
   */
  private judgeAgain(
    s: UnlockedState,
    secretId: string,
    caller: CallerContext | undefined,
    detail: Record<string, unknown>,
    handle: string,
    attribution: AuditAttribution | undefined,
  ): Promise<unknown> | undefined {
    let holds = false;
    try {
      const refusal = this.auditedLoad(s, secretId, detail, attribution, () =>
        this.callerRefusal(s, secretId, caller, "use", handle, () => {
          holds = true;
        }),
      );
      if (refusal === undefined) return undefined;
      this.refuseCaller(
        s,
        refusal,
        AuditEventType.SECRET_USE,
        detail,
        secretId,
        caller,
        attribution,
      );
    } catch (err) {
      if (!holds) return Promise.resolve(err);
      const ending = isRecordedRefusal(err)
        ? this.terminateAfterRow(s, secretId, "use_denied", attribution)
        : s.mcpRegistry.terminate(secretId, "use_denied", attribution);
      return ending.then(() => err);
    }
  }

  /**
   * The audited resolve every secret-scoped configuration accessor performs,
   * as one call: resolve the handle; audit a failed resolution under
   * the operation's own event type and conceal an ambiguity for a grantless
   * token caller; then ask whether the caller still holds — ahead of a failed
   * resolution's answer too — and run the per-secret gate — before anything is
   * decrypted, written, or terminated. Ten callers, byte-identical in behavior — the
   * eight secret-scoped configuration accessors, `keptResponseHeaders` and
   * `enforceCallerPolicy`, which adds only the caller-less short-circuit in
   * front of it; the regression net is the `SITES` and `CONCEAL_SITES` tables
   * of vault-engine.handle-resolution.test.ts. `resolved` is handed the secret
   * before the gate runs, so a caller's net can name it where the gate throws.
   */
  private async resolveForConfig(
    s: UnlockedState,
    handle: string,
    caller: CallerContext | undefined,
    permission: Permission,
    eventType: AuditEventType,
    detail: Record<string, unknown>,
    resolved?: (secret: Secret) => void,
  ): Promise<Secret> {
    let secret: Secret;
    try {
      secret = await s.secretManager.resolveHandle(handle);
    } catch (err) {
      this.assertCallKeys(s);
      this.refuseEndedCaller(s, caller, eventType, detail);
      this.auditDenied(s, eventType, err, detail, undefined, caller);
      const concealed = await this.concealHandleError(s, err, handle, caller);
      this.assertCallKeys(s);
      throw concealed;
    }
    this.assertCallKeys(s);
    resolved?.(secret);
    this.judgeCaller(s, secret.id, caller, permission, eventType, detail, handle);
    return secret;
  }

  /**
   * Handle-resolving wrapper around checkResolvedCallerPolicy for engine
   * methods whose secret manager call resolves internally. With no caller
   * (trusted local path) this is a no-op — no extra handle resolution,
   * byte-identical behavior; with a caller — the tokenless stdio server's
   * synthetic caller included — a resolution failure is audited as
   * the denied operation (with the requesting principal), concealed for a
   * grantless token caller when ambiguous, and rethrown. The resolved record is
   * returned so the wrapped method does not resolve the same handle a second
   * time; `undefined` marks the caller-less path, which never resolved
   * here at all.
   */
  private async enforceCallerPolicy(
    s: UnlockedState,
    handle: string,
    caller: CallerContext | undefined,
    permission: Permission,
    eventType: AuditEventType,
    detail: Record<string, unknown>,
  ): Promise<Secret | undefined> {
    if (!caller) return undefined;
    return await this.resolveForConfig(s, handle, caller, permission, eventType, detail);
  }

  private assertUnlocked(): UnlockedState {
    const s = this.assertUnlockedWithoutSlide();
    // Every authenticated operation passes through here — the session TTL
    // slides on use (thesis §5.4.7), not on process liveness.
    this.touchSession();
    return s;
  }

  /**
   * `assertUnlocked` without the slide: the TTL enforcement and the sealed
   * refusal only. For the agent socket's listings and refusals, which arrive
   * with no token — the consumer directory's mode is all that admits them —
   * and must not hold a file session open by polling (only a signature slides),
   * for a running OAuth flow's check, which would by waiting, and for the row of
   * a flow's end.
   */
  private assertUnlockedWithoutSlide(): UnlockedState {
    // Synchronous TTL enforcement: an engine kept alive past its session
    // expiry (SDK direct mode never ran the monitor before) seals here on the
    // next authenticated operation — the monitor stays the ≤30 s backstop.
    if (
      this.state === VaultState.UNLOCKED &&
      this.sessionExpiresAt !== null &&
      Date.now() > this.sessionExpiresAt
    ) {
      const ended = this.sessionId;
      this.sealExpired();
      if (ended !== null) this.eraseAfterLazySeal(ended);
    }
    if (this.state !== VaultState.UNLOCKED) {
      throw VaultError.vaultLocked();
    }
    return {
      store: this.store as SqliteStore,
      kek: this.kek as Uint8Array,
      jwtKey: this.jwtKey as Uint8Array,
      auditKey: this.auditKey as Uint8Array,
      vaultId: this.vaultId as string,
      secretManager: this.secretManager as SecretManager,
      policyEngine: this.policyEngine as PolicyEngine,
      agentRegistry: this.agentRegistry as AgentRegistry,
      auditLogger: this.auditLogger as AuditLogger,
      auditQuery: this.auditQuery as AuditQuery,
      httpInjector: this.httpInjector as HttpInjector,
      processInjector: this.processInjector as ProcessInjector,
      mcpInjector: this.mcpInjector as McpInjector,
      mcpRegistry: this.mcpRegistry as McpConnectionRegistry,
      databaseInjector: this.databaseInjector as DatabaseInjector,
      sshInjector: this.sshInjector as SshInjector,
      gitInjector: this.gitInjector as GitInjector,
      smtpInjector: this.smtpInjector as SmtpRunner,
      imapInjector: this.imapInjector as ImapRunner,
      websocketExecutor: this.websocketExecutor,
      sftpExecutor: this.sftpExecutor,
      dockerExecutor: this.dockerExecutor,
      sshBootstrap: this.sshBootstrap,
      sftpRender: this.sftpRender,
    };
  }

  private initManagers(): void {
    const store = this.store as SqliteStore;
    const kek = this.kek as Uint8Array;
    const auditKey = this.auditKey as Uint8Array;

    const logger = new AuditLogger(store, auditKey);
    const registry = new McpConnectionRegistry(logger);
    this.secretManager = new SecretManager(store, kek, (secretId, handle) => {
      logger.log({
        eventType: AuditEventType.SECRET_EXPIRE,
        secretId,
        detail: { handle },
        // Read at the write: an unlock writes the session after the managers are built.
        sessionId: this.sessionId ?? undefined,
      });
      // An expired credential must not stay live in a downstream child.
      // Queued rather than awaited: this hook runs inside the status-write
      // transaction, so the terminate — which writes its own audit row —
      // runs after that transaction has committed.
      queueMicrotask(() => {
        void registry.terminate(secretId, "secret_expired").catch(() => undefined);
      });
    });
    this.policyEngine = new PolicyEngine(store);
    this.agentRegistry = new AgentRegistry(store);
    this.auditLogger = logger;
    this.auditQuery = new AuditQuery(store, auditKey);
    this.httpInjector = new HttpInjector(logger);
    this.processInjector = new ProcessInjector(logger);
    this.mcpRegistry = registry;
    this.mcpInjector = new McpInjector(logger, registry);
    this.databaseInjector = new DatabaseInjector(logger);
    this.sshInjector = new SshInjector(logger);
    this.gitInjector = new GitInjector(logger);
    // The v1.3 mail injectors take no AuditLogger: they return a metadata-only
    // projection and the engine writes the `secret.use` row.
    this.smtpInjector = new SmtpInjector({
      vaultFiles: [this.options.dbPath, this.options.sessionPath],
      daemon: () => this.daemonPaths,
    });
    this.imapInjector = new ImapInjector();
  }

  private wipeKeys(): void {
    // A credential the egress proxy still holds is recorded before the keys go,
    // while the logger lives: its one row says the vault sealed under it.
    for (const close of [...this.openProxyLeases]) {
      try {
        close({ error: ErrorCode.VAULT_LOCKED });
      } catch {
        // The wipe goes on: a failed write must not keep the keys in memory.
      }
    }
    for (const seal of [...this.openRenders]) {
      try {
        seal();
      } catch {
        // Likewise: a seal that throws must not keep the keys in memory.
      }
    }
    for (const use of [...this.openUses]) {
      try {
        this.endUse(use, VaultError.vaultLocked(), use.detail);
      } catch {
        // Likewise.
      }
    }
    for (const abort of this.openBootstraps) abort.abort();
    for (const open of [
      this.openProxyLeases,
      this.openRenders,
      this.openUses,
      this.openBootstraps,
    ]) {
      open.forgetRegistrations();
    }
    this.auditLogger?.seal();
    if (this.kek) {
      wipeBuffer(this.kek);
      this.kek = null;
    }
    if (this.jwtKey) {
      wipeBuffer(this.jwtKey);
      this.jwtKey = null;
    }
    if (this.auditKey) {
      wipeBuffer(this.auditKey);
      this.auditKey = null;
    }

    // Every seal path funnels through here: no downstream MCP child may
    // outlive the keys that authorized it.
    this.mcpRegistry?.killAllSync();
    this.oauthRefreshInFlight.clear();
    this.agentSocketBlobs.clear();
    this.keptHeaderRecords.clear();
    this.bootstrapHolds.clear();

    this.secretManager = null;
    this.policyEngine = null;
    this.agentRegistry = null;
    this.auditLogger = null;
    this.auditQuery = null;
    this.httpInjector = null;
    this.processInjector = null;
    this.mcpInjector = null;
    this.mcpRegistry = null;
    this.sessionId = null;
    this.unlockedBy = null;
    this.vaultId = null;
    this.sessionExpiresAt = null;
  }

  // ---------------------------------------------------------------------------
  // Private: session
  // ---------------------------------------------------------------------------

  private async writeNewSession(sessionId: string, afterSettle?: () => void): Promise<void> {
    // Memory mode keeps the keys in this process alone: there is no file to write.
    if (this.sessionMode === "memory") return;
    this.sessionWriteInFlight = true;
    try {
      // A use-driven expiry slide may be writing the session file right now
      // (e.g. changePassword's own assertUnlocked started one) — settle it so
      // the two writers cannot collide on the write-then-rename, and so an old
      // session's slide lands before the new expiry is set, never after it.
      await this.settleSessionSlide();
      afterSettle?.();

      const kek = this.kek as Uint8Array;
      const jwtKey = this.jwtKey as Uint8Array;
      const auditKey = this.auditKey as Uint8Array;
      const vaultId = this.vaultId as string;

      const sessionKey = generateRandomBytes(AES_KEY_LENGTH);
      try {
        this.sessionId = sessionId;

        // Wrap KEK, JWT key, and audit key with session key
        const wrappedKek = encrypt(sessionKey, kek, AAD_SESSION_KEK);
        const wrappedJwt = encrypt(sessionKey, jwtKey, AAD_SESSION_JWT);
        const wrappedAudit = encrypt(sessionKey, auditKey, AAD_SESSION_AUDIT);

        const session = SessionManager.createSessionData(
          sessionId,
          vaultId,
          Buffer.from(sessionKey.buffer, sessionKey.byteOffset, sessionKey.byteLength).toString(
            "base64",
          ),
          Buffer.from(wrappedKek.ciphertext).toString("base64"),
          Buffer.from(wrappedKek.iv).toString("base64"),
          Buffer.from(wrappedKek.tag).toString("base64"),
          Buffer.from(wrappedJwt.ciphertext).toString("base64"),
          Buffer.from(wrappedJwt.iv).toString("base64"),
          Buffer.from(wrappedJwt.tag).toString("base64"),
          Buffer.from(wrappedAudit.ciphertext).toString("base64"),
          Buffer.from(wrappedAudit.iv).toString("base64"),
          Buffer.from(wrappedAudit.tag).toString("base64"),
          this.sessionTtlMs,
        );

        await this.sessionManager.writeSession(session);
        this.sessionExpiresAt = session.expires_at;
      } finally {
        wipeBuffer(sessionKey);
      }
    } finally {
      this.sessionWriteInFlight = false;
    }
  }

  private startSessionMonitor(): void {
    if (this.sessionMode === "memory") {
      this.startExpiredEraseTick();
      return;
    }
    this.stopSessionMonitor();
    this.lastSessionSlideAt = 0;
    this.sessionReadFailing = false;
    this.sessionMonitorInterval = setInterval(() => {
      void this.sessionMonitorTick();
    }, SESSION_CLEANUP_INTERVAL_MS);

    // Don't block Node.js exit
    if (this.sessionMonitorInterval.unref) {
      this.sessionMonitorInterval.unref();
    }
  }

  private startExpiredEraseTick(): void {
    if (this.expiredEraseInterval) return;
    this.expiredEraseInterval = setInterval(() => {
      void this.eraseExpiredSessionOnTick();
    }, SESSION_CLEANUP_INTERVAL_MS);
    if (this.expiredEraseInterval.unref) {
      this.expiredEraseInterval.unref();
    }
  }

  /**
   * The file-mode monitor's tick, one turn of the lifecycle queue, in this order: it returns
   * where the engine holds nothing; slides the session (touchSession) where a use is in flight —
   * an entry of the four open sets registered since the last wipe and less than
   * `USE_IN_FLIGHT_BOUND_MS` ago — so the TTL runs from the end of the last use and never slides
   * by mere liveness; settles a slide in flight; seals, without reading the file, where the
   * engine's own copy of the expiry has passed with no use in flight, whatever another process's
   * slides keep the file at; else reads the file and seals where it is gone or not this session's.
   *
   * Identity, not merely presence: a file carrying a different `session_id` was written by
   * another process's unlock, and one whose `key_protection` is not this protector's scheme is a
   * downgraded copy. A read that fails is no evidence the session ended: the tick skips, told
   * once (`skipping the session check: …`) until a tick reads, and the own copy still seals. The
   * seal erases the file of the session it held where that file has expired (by its id: another's
   * is kept).
   */
  private async sessionMonitorTick(): Promise<void> {
    await this.runLifecycle(async () => {
      if (!this.holdsSession()) return;
      const useInFlight = (): boolean => {
        const now = Date.now();
        return [this.openUses, this.openRenders, this.openBootstraps, this.openProxyLeases].some(
          (open) => open.holdsUseInFlight(now),
        );
      };
      if (useInFlight()) this.touchSession();
      await this.settleSessionSlide();
      const copy = this.sessionExpiresAt;
      if (copy === null || Date.now() <= copy || useInFlight()) {
        let session: SessionFile | null;
        try {
          session = await this.sessionManager.readStoredSession();
        } catch (err) {
          if (!this.sessionReadFailing) this.tellSessionFileWarning(sessionReadWarning(err));
          this.sessionReadFailing = true;
          return;
        }
        this.sessionReadFailing = false;
        if (session && this.sessionManager.matchesExpectation(session, this.sessionExpectation())) {
          return;
        }
      }
      const ended = this.sessionId;
      this.state = VaultState.SEALED;
      try {
        await this.mcpRegistry?.closeAll("session_expired");
      } finally {
        this.wipeKeys();
        this.store?.close();
        this.store = null;
        this.stopSessionMonitor();
        if (ended !== null) {
          await this.sessionManager
            .eraseSessionIf({ expired: true, sessionIds: [ended] })
            .catch((err: unknown) => {
              this.tellSessionFileWarning(expiredEraseWarning(err));
            });
        }
      }
    }).catch(() => undefined);
  }

  /**
   * A memory-mode engine's monitor tick, outside the lifecycle queue: the erase of an expired
   * session file beside it, one at a time — a tick while one runs does nothing. An attempt fails
   * where it throws, or where it erases no file and a warning reaches the seam while it runs — the
   * session manager's, or the public `eraseExpiredSession()`'s own —, so a file it cannot read
   * makes a failing attempt. A failing attempt tells, the warnings then the erase's own, each line
   * whose text its run of failing attempts has not told yet: the session manager tells some lines
   * only once, so a line dropped here would never be told. An attempt that erases a file tells
   * its warnings.
   */
  private async eraseExpiredSessionOnTick(): Promise<void> {
    if (this.expiredEraseRunning) return;
    this.expiredEraseRunning = true;
    const held: Error[] = [];
    this.heldSessionWarnings = held;
    let failure: Error | null = null;
    let erased = false;
    try {
      const outcome = await this.sessionManager.eraseSessionIf(
        { expired: true },
        { tellUnreadable: true },
      );
      erased = outcome === "erased";
    } catch (err) {
      failure = expiredEraseWarning(err);
    } finally {
      this.heldSessionWarnings = null;
      this.expiredEraseRunning = false;
    }
    const warnings = failure ? [...held, failure] : held;
    if (erased || warnings.length === 0) {
      for (const warning of warnings) this.tellSessionFileWarning(warning);
      this.expiredEraseTold.clear();
      return;
    }
    const untold = warnings.filter((warning) => !this.expiredEraseTold.has(warning.message));
    for (const warning of untold) {
      this.expiredEraseTold.add(warning.message);
      this.tellSessionFileWarning(warning);
    }
  }

  /**
   * The lazy seal's erase of the session it ended, where that session's file has expired: one
   * turn of the lifecycle queue, awaited by no one, a failure told to the warning seam.
   */
  private eraseAfterLazySeal(sessionId: string): void {
    void this.runLifecycle(() =>
      this.sessionManager.eraseSessionIf({ expired: true, sessionIds: [sessionId] }),
    ).catch((err: unknown) => {
      this.tellSessionFileWarning(expiredEraseWarning(err));
    });
  }

  /**
   * A failure path's erase (file mode): the session file where its `session_id` is one of
   * `sessionIds`, another session's kept; a failed erase is told to the warning seam, never thrown,
   * so the caller's own error stays the answer.
   */
  private async eraseSessionsById(sessionIds: readonly (string | null)[]): Promise<void> {
    if (this.sessionMode !== "file") return;
    try {
      await this.sessionManager.eraseSessionIf({
        sessionIds: sessionIds.filter((id): id is string => id !== null),
      });
    } catch (err) {
      this.tellSessionFileWarning(sessionEraseWarning(err));
    }
  }

  private runLifecycle<T>(turn: () => Promise<T>): Promise<T> {
    const run = this.lifecycle.then(turn);
    this.lifecycle = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private holdsSession(): boolean {
    return (
      this.kek !== null ||
      this.jwtKey !== null ||
      this.auditKey !== null ||
      this.auditLogger !== null
    );
  }

  /**
   * Synchronous seal on lazily-detected TTL expiry (from assertUnlocked), the
   * seal of every install's failure after its wipe (initVault, unlockFromSlot,
   * loadSession), and the body of sealAfterFailedSessionWrite. The async monitor
   * tick does a graceful downstream close; here wipeKeys()'s killAllSync
   * suffices — the operation that tripped this is about to throw.
   */
  private sealExpired(): void {
    this.wipeKeys();
    this.store?.close();
    this.store = null;
    this.state = VaultState.SEALED;
    this.sessionExpiresAt = null;
    this.stopSessionMonitor();
  }

  /**
   * Seal after changePassword's session write failed once the new password was
   * committed: the engine must not stay unlocked with no protected session
   * file behind it. The same wipe-close-seal as sealExpired, so the SDK
   * direct client and the CLI see exactly the sealed engine the thrown
   * SESSION_KEYSTORE_UNAVAILABLE, or the INTERNAL_ERROR that says the password
   * is changed, describes.
   */
  private sealAfterFailedSessionWrite(): void {
    this.sealExpired();
  }

  /**
   * What this engine believes its session file is: the session it holds keys
   * for, under the tag its own protector writes. The slide and the monitor
   * compare against the same object, so they can never disagree about whose
   * session the file describes. During this engine's own write the
   * expectation carries the scheme only, because the file on disk is
   * legitimately either the old session or the new one.
   */
  private sessionExpectation(): SessionExpectation {
    return {
      ...(this.sessionId !== null && !this.sessionWriteInFlight
        ? { sessionId: this.sessionId }
        : {}),
      scheme: this.sessionManager.protectionScheme,
    };
  }

  /**
   * Slide the session's expiry window on authenticated use, throttled to one
   * write per SESSION_SLIDE_INTERVAL_MS per process — the same file-write
   * cadence the monitor produced when it did the sliding. Called from
   * assertUnlocked (every authenticated operation passes through it), again on
   * use_secret completion and by the file-mode check while a use is in flight,
   * so a long-running action both starts and ends with a fresh window and is not
   * cut by its own length. Fire-and-forget: a failed or already-expired
   * slide never fails the operation — expiry enforcement stays with the
   * monitor. The slide operates on the stored form (no keystore roundtrip);
   * a lock() that holds a session settles an in-flight slide before erasing the
   * file, one that holds none leaves the order to the session mutex.
   */
  private touchSession(): void {
    if (this.state !== VaultState.UNLOCKED) return;
    // Memory mode has no session file to slide; one in the directory is an administrator's.
    if (this.sessionMode === "memory") return;
    const now = Date.now();
    if (this.sessionSlide !== null || now - this.lastSessionSlideAt < SESSION_SLIDE_INTERVAL_MS) {
      return;
    }
    this.lastSessionSlideAt = now;
    this.sessionSlide = this.sessionManager
      .extendSession(this.sessionTtlMs, true, this.sessionExpectation())
      .then((updated) => {
        // Track the new expiry; a null result means the file this engine holds
        // keys for is gone — erased by another process's lock, or replaced by
        // another process's unlock (a different session_id) or a downgraded
        // key_protection tag — so mark expired and let the next op seal.
        this.sessionExpiresAt = updated ? updated.expires_at : 0;
      })
      .catch(() => undefined)
      .finally(() => {
        this.sessionSlide = null;
      });
  }

  /** Await an in-flight expiry slide (never throws — slides swallow errors). */
  private async settleSessionSlide(): Promise<void> {
    if (this.sessionSlide) await this.sessionSlide;
  }

  private stopSessionMonitor(): void {
    if (this.sessionMonitorInterval) {
      clearInterval(this.sessionMonitorInterval);
      this.sessionMonitorInterval = null;
    }
  }

  /**
   * The session-file warning seam, the session manager's warnings among them: held while the
   * memory-mode tick's erase runs, else told to `onSessionFilePermissionRepairFailure`.
   */
  private tellSessionFileWarning(warning: Error): void {
    if (this.heldSessionWarnings) {
      this.heldSessionWarnings.push(warning);
      return;
    }
    try {
      this.options.onSessionFilePermissionRepairFailure?.(warning);
    } catch {
      /* a warning is told; it cannot fail the step it tells of */
    }
  }

  // ---------------------------------------------------------------------------
  // Private: lockout
  // ---------------------------------------------------------------------------

  private checkLockout(store: SqliteStore): void {
    const lockoutUntil = store.getMeta("lockout_until");
    if (lockoutUntil) {
      const until = parseInt(lockoutUntil, 10);
      if (Date.now() < until) {
        throw VaultError.lockoutActive(until - Date.now());
      }
    }
  }

  private incrementLockout(store: SqliteStore): void {
    const attempts = parseInt(store.getMeta("failed_attempts") ?? "0", 10) + 1;
    store.setMeta("failed_attempts", String(attempts));

    if (attempts >= LOCKOUT_MAX_ATTEMPTS) {
      const lockoutIndex = Math.min(
        Math.floor((attempts - LOCKOUT_MAX_ATTEMPTS) / LOCKOUT_MAX_ATTEMPTS),
        LOCKOUT_DURATIONS_MS.length - 1,
      );
      const duration =
        LOCKOUT_DURATIONS_MS[lockoutIndex] ??
        LOCKOUT_DURATIONS_MS[LOCKOUT_DURATIONS_MS.length - 1] ??
        1800_000;
      store.setMeta("lockout_until", String(Date.now() + duration));
    }
  }

  // ---------------------------------------------------------------------------
  // Private: JWT (HMAC-SHA256, no external deps)
  // ---------------------------------------------------------------------------

  private signJwt(payload: VaultApiToken): string {
    const jwtKey = this.jwtKey as Uint8Array;
    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const signature = createHmac("sha256", jwtKey).update(`${header}.${body}`).digest("base64url");

    return `${header}.${body}.${signature}`;
  }

  private verifyJwt(token: string): VaultApiToken {
    const jwtKey = this.jwtKey as Uint8Array;
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token format");
    }

    const [header, body, signature] = parts as [string, string, string];

    // Verify signature using timing-safe comparison
    const expectedSig = createHmac("sha256", jwtKey).update(`${header}.${body}`).digest();

    const actualSig = Buffer.from(signature, "base64url");

    if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token signature");
    }

    let payload: VaultApiToken;
    try {
      payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as VaultApiToken;
    } catch {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token payload");
    }
    if (
      typeof payload !== "object" ||
      payload === null ||
      !(Object.values(TokenPrincipalTypeValues) as string[]).includes(payload.principal_type)
    ) {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token payload");
    }
    return payload;
  }

  // ---------------------------------------------------------------------------
  // Private: helpers
  // ---------------------------------------------------------------------------

  private validatePassword(password: string): void {
    if (password.length < MIN_PASSWORD_LENGTH) {
      throw VaultError.weakPassword(MIN_PASSWORD_LENGTH);
    }
  }

  private loadWrappedKey(store: SqliteStore, prefix: string): WrappedKey {
    const ct = store.getMeta(`${prefix}`);
    const iv = store.getMeta(`${prefix}_iv`);
    const tag = store.getMeta(`${prefix}_tag`);
    if (!ct || !iv || !tag) {
      throw VaultError.vaultCorrupted(`Missing ${prefix}`);
    }
    return {
      ciphertext: new Uint8Array(Buffer.from(ct, "base64")),
      iv: new Uint8Array(Buffer.from(iv, "base64")),
      tag: new Uint8Array(Buffer.from(tag, "base64")),
    };
  }

  private storeWrappedKey(store: SqliteStore, prefix: string, key: WrappedKey): void {
    store.setMeta(`${prefix}`, Buffer.from(key.ciphertext).toString("base64"));
    store.setMeta(`${prefix}_iv`, Buffer.from(key.iv).toString("base64"));
    store.setMeta(`${prefix}_tag`, Buffer.from(key.tag).toString("base64"));
  }

  private loadBase64Meta(store: SqliteStore, key: string): Uint8Array {
    const value = store.getMeta(key);
    if (!value) {
      throw VaultError.vaultCorrupted(`Missing ${key}`);
    }
    return new Uint8Array(Buffer.from(value, "base64"));
  }
}
