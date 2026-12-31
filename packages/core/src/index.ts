// Crypto
export { encrypt, decrypt } from "./crypto/aes-gcm.js";
export type { EncryptResult } from "./crypto/aes-gcm.js";
export { deriveKey, generateSalt } from "./crypto/argon2.js";
export { deriveSubkey } from "./crypto/hkdf.js";
export {
  createVaultKeys,
  unlockVault,
  wrapKekWithUnlockKey,
  unlockVaultWithKey,
  wrapDek,
  unwrapDek,
  encryptSecretValue,
  decryptSecretValue,
  encryptName,
  decryptName,
  changePassword,
  wrapKeyWithKek,
  unwrapKeyFromKek,
  computeNameHmac,
} from "./crypto/key-hierarchy.js";
export type {
  VaultKeys,
  UnlockedKeys,
  WrappedDek,
  EncryptedValue,
  WrappedKey,
  UnlockKeySlot,
} from "./crypto/key-hierarchy.js";
export { generateRandomBytes, generateUUIDv7, wipeBuffer } from "./crypto/random.js";
export { ownBytes, withOwnBytes } from "./crypto/plaintext.js";
export { assertCertificatePemFits } from "./crypto/pem-text.js";
export { privateKeyFromPem } from "./crypto/private-key.js";

// Storage
export { SqliteStore } from "./storage/sqlite-store.js";
export type {
  SecretFilter,
  AuditFilter,
  AuditEventCount,
  OAuthTokenRow,
  CertificateRow,
  InjectionPolicyRow,
  McpServerRow,
  ConnectionConfigRow,
  AgentRow,
  IssuedTokenRow,
  IssuedTokenFilter,
} from "./storage/sqlite-store.js";
export { VAULT_COPY_WORKER_SOURCE, takeVaultCopy } from "./storage/vault-copy.js";
export { databaseHoldsVault } from "./storage/vault-probe.js";
export {
  backupFileName,
  isBackupTempName,
  newestBackupAt,
  parseBackupFileName,
  removeBackupTemps,
} from "./storage/backup-names.js";
export { BACKUP_STOP_DRAIN_TIMEOUT_MS, BackupScheduler } from "./storage/backup-scheduler.js";
export type { BackupSchedulerOptions } from "./storage/backup-scheduler.js";

// Session
export { SessionManager } from "./session/session-manager.js";
export type { SessionManagerOptions } from "./session/session-manager.js";
export {
  DpapiSessionKeyProtector,
  NoneSessionKeyProtector,
  createSessionKeyProtector,
} from "./session/session-key-protector.js";
export type {
  SessionKeyProtector,
  DpapiSessionKeyProtectorOptions,
} from "./session/session-key-protector.js";
export {
  KeystoreWrappedSessionKeyProtector,
  WRAPPING_KEY_LENGTH,
} from "./session/wrapping-key-store.js";
export type { WrappingKeyStore } from "./session/wrapping-key-store.js";
export { KeychainWrappingKeyStore } from "./session/keychain-store.js";
export type { KeychainWrappingKeyStoreOptions } from "./session/keychain-store.js";
export {
  KeyringWrappingKeyStore,
  SecretServiceWrappingKeyStore,
  findLinuxKeystoreBinary,
} from "./session/linux-keystores.js";
export type {
  KeyringWrappingKeyStoreOptions,
  SecretServiceWrappingKeyStoreOptions,
} from "./session/linux-keystores.js";
export {
  readUnlockCredential,
  readUnlockKeyDpapi,
  readUnlockKeyFile,
  UNLOCK_KEY_DPAPI_MAX_BYTES,
  writeUnlockKeyDpapi,
  writeUnlockKeyFile,
} from "./session/unlock-key-source.js";
export type { ReadUnlockKeyFileOptions } from "./session/unlock-key-source.js";
export {
  AclFailure,
  aclFailureText,
  holdsOnlyVaultAccounts,
  listWindowsAclChain,
  listWindowsAclSync,
  restrictWindowsAclToVaultAccounts,
} from "./session/owner-only.js";
export type { WindowsAclListing, WindowsAclEntry } from "./session/owner-only.js";
export {
  WIN32_PARENT_RIGHTS,
  WIN32_REPLACE_RIGHTS,
  WIN32_TRUSTED_SIDS,
  assertHeldDir,
  assertOwnerOnlyDir,
  assertUnlinkedDir,
  heldVerdict,
  isHeldPath,
  isLinkPath,
  posixHeld,
  win32Held,
} from "./session/path-trust.js";
export type { HeldVerdict } from "./session/path-trust.js";

// Audit
export { AuditLogger } from "./audit/audit-logger.js";
export type { AuditLogOptions } from "./audit/audit-logger.js";
export { AuditQuery } from "./audit/audit-query.js";
export type {
  AuditAnchorStatus,
  AuditChainAnchorInput,
  AuditChainTailLink,
  AuditChainVerification,
  AuditCounts,
  AuditQueryOptions,
  DecryptedAuditEvent,
} from "./audit/audit-query.js";

// Access
export { AgentRegistry } from "./access/agent-registry.js";
export { PolicyEngine } from "./access/policy-engine.js";
export type { GrantPolicyInput, PolicyPrincipal } from "./access/policy-engine.js";
export { TokenRotationScheduler } from "./access/token-rotation.js";
export type {
  TokenRotationEngine,
  TokenRotationSchedulerOptions,
  TokenRotationSpec,
} from "./access/token-rotation.js";

// Secrets
export { SecretManager } from "./secrets/secret-manager.js";
export type { CreateSecretInput, SecretInfo } from "./secrets/secret-manager.js";

// Injection
export {
  validateUrl,
  validateHostPort,
  isPrivateIp,
  isLoopback,
  loopbackBindAddress,
} from "./injection/url-validator.js";
export type {
  LoopbackBind,
  UrlSchemePolicy,
  ValidatedHostPort,
  ValidatedUrl,
  ValidationSubject,
} from "./injection/url-validator.js";
export { HttpInjector } from "./injection/http-injector.js";
export { createPinnedLookup } from "./injection/http-injector.js";
export type { HttpInjectorRequest } from "./injection/http-injector.js";
export { answerObject, answerSeconds, pinnedPost } from "./injection/pinned-post.js";
export type { PinnedAnswer } from "./injection/pinned-post.js";
export { TlsWitness, pqRefusalIn, vaultConnector } from "./injection/pq-tls.js";
export type { TlsFacts } from "./injection/pq-tls.js";
export { vaultFetch } from "./injection/vault-fetch.js";
export { InjectionGuard } from "./injection/injection-guard.js";
export { ProcessInjector } from "./injection/process-injector.js";
export { spawnCaptured } from "./injection/spawn-captured.js";
export type { SpawnCapturedResult, SpawnCapturedOptions } from "./injection/spawn-captured.js";
export {
  resolveJobWrapper,
  wrapInJob,
  isJobWrapperFailure,
  resetJobWrapperProbeForTests,
  forceJobWrapperUnavailableForTests,
  setJobWrapperUnavailableHandler,
  restrictToOwner,
  jobWrapperCacheDirs,
  JOB_WRAPPER_SOURCE_SHA256,
  JOB_WRAPPER_KEEP_FLAG,
  JOB_WRAPPER_STRICT_FLAG,
} from "./injection/win32-job-wrapper.js";
export type {
  TreeKillMechanism,
  JobWrap,
  JobWrapMode,
  JobWrapMiss,
  JobWrapperSeams,
  JobWrapperResolution,
  RestrictSeams,
} from "./injection/win32-job-wrapper.js";
export {
  requireNetworkIsolation,
  resetNetworkIsolationProbeForTests,
  forceNetworkIsolationUnavailableForTests,
  SANDBOX_EXEC_DENY_NETWORK_PROFILE,
} from "./injection/network-isolation.js";
export type {
  NetworkIsolationMechanism,
  NetworkIsolationWrap,
  NetworkIsolationSeams,
} from "./injection/network-isolation.js";
export {
  requireFsIsolation,
  requireCombinedIsolation,
  resetFsIsolationProbeForTests,
  forceFsIsolationUnavailableForTests,
  LANDLOCK_PREFIX_ARGS,
  LINUX_SETPRIV_CANDIDATES,
  SANDBOX_EXEC_DENY_WRITE_PROFILE,
  SANDBOX_EXEC_DENY_NETWORK_AND_WRITE_PROFILE,
} from "./injection/fs-isolation.js";
export {
  LINUX_BWRAP_CANDIDATES,
  BWRAP_NETWORK_PREFIX_ARGS,
  BWRAP_FS_PREFIX_ARGS,
  BWRAP_COMBINED_PREFIX_ARGS,
} from "./injection/bwrap.js";
export type {
  FsIsolationMechanism,
  FsIsolationWrap,
  FsIsolationSeams,
} from "./injection/fs-isolation.js";
export { requireIsolation } from "./injection/isolation.js";
export type { IsolationWrap, IsolationDimensions } from "./injection/isolation.js";
export { DatabaseInjector } from "./injection/database-injector.js";
export type {
  DbEngineAdapter,
  DbConnection,
  DbConnectOptions,
  DbQueryResult,
} from "./injection/db-adapters.js";
export { SshInjector } from "./injection/ssh-injector.js";
export { sshKeyFingerprint } from "./injection/ssh-common-keys.js";
export { EphemeralSshAgent } from "./injection/ssh-agent/index.js";
export type {
  AgentBinding,
  AgentIdentity,
  AgentSignRequest,
} from "./injection/ssh-agent/agent-connection.js";
export { AgentSocketServer } from "./injection/ssh-agent/agent-socket-server.js";
export type {
  AgentSocketEngine,
  AgentSocketServerOptions,
} from "./injection/ssh-agent/agent-socket-server.js";
export { prepareUnixSocketPath } from "./injection/ssh-agent/unix-socket.js";
export {
  analyzeKeyMaterial,
  assertOpensshKeyLoads,
  decryptKeyForImport,
} from "./injection/ssh-agent/key-import.js";
export type { KeyMaterialKind } from "./injection/ssh-agent/key-import.js";
export {
  sshPrivateKeyDescriptor,
  sshPublicKeyDescriptor,
} from "./injection/ssh-agent/key-descriptor.js";
export { GitInjector } from "./injection/git-injector.js";
export {
  parseGitVersion,
  gitVersionAtLeast,
  GIT_MIN_VERSION,
  GIT_PIN_MIN_VERSION,
  GIT_WIN32_OWNER_MIN_VERSION,
} from "./injection/git-injector-version.js";
export type { GitVersionFloor } from "./injection/git-injector-version.js";
export {
  matchesUrlAllowlist,
  matchesHostAllowlist,
  matchesHostPortAllowlist,
  resolveAndMatchCommand,
  resolveExecutable,
  resolveExecutablePaths,
  controlledPathDirs,
} from "./injection/allowlist.js";
export type { HostPortTarget } from "./injection/allowlist.js";
export type { DaemonPaths } from "./injection/local-path.js";
export { redactSecretEncodings, mapStringLeaves } from "./injection/output-sanitizer.js";
export { remoteErrorToken, unreachedEndpoint } from "./injection/error-words.js";
export type { RemoteEndpoint } from "./injection/error-words.js";
export { sanitizeUseSecretResult } from "./injection/sanitize-result.js";
export { renderEntryDetail, renderEntryDigest } from "./injection/render-entry-digest.js";
export type { RenderEntryDetail } from "./injection/render-entry-digest.js";
export { McpInjector } from "./injection/mcp-injector.js";
export { McpConnectionRegistry } from "./injection/mcp-registry.js";
export type { McpConnectionEntry, McpEntryState } from "./injection/mcp-registry.js";
export { StdioChildTransport } from "./injection/mcp-stdio-transport.js";
export type { ChildExitInfo, StdioChildParams } from "./injection/mcp-stdio-transport.js";

// VaultEngine
export { PROXY_CA_CLASSICAL_HANDLE, PROXY_CA_HANDLE, VaultEngine } from "./vault-engine.js";
export type {
  AuditChainVerificationReport,
  CreateProxyCaInput,
  ProxyCaCertificate,
  ProxyCaCreated,
  ProxyCaMaterial,
  ProxyCaStatus,
  ProxyClassicalCa,
  ProxyClassicalCaPlan,
  ProxyLease,
  ProxyOutcome,
  ProxyTarget,
  RevokeSecretResult,
  VaultEngineOptions,
} from "./vault-engine.js";
