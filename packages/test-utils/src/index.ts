export { expectVaultError } from "./expect-vault-error.js";
export { expectAbsent } from "./expect-absent.js";
export { allZero, copiesOf } from "./buffers.js";
export { nonReadAuditCount, storeDbOf } from "./engine-store.js";
export { gitEnv } from "./git-env.js";
export { canon, keyNeedles } from "./key-needles.js";
export type { Needle } from "./key-needles.js";
export {
  describeBuildOutput,
  describeCrossPackageImports,
  describeRuntimeDependencyConfinement,
  describeWorkspaceDeps,
  FORBIDDEN_MODULE_MARKER,
  getPkgRoot,
  resolveTripwireImportUrl,
} from "./scaffold-helpers.js";
export { isConnectionRefused, isIpv6BindUnavailable } from "./skip-reasons.js";
export { protectorTimer } from "./protector-timer.js";
export type { ProtectorTimer, TimedProtector, TimedProtectorTarget } from "./protector-timer.js";
export { SERIES_TRIGGER_MS, recordSeriesLine } from "./ci-series.js";
export type { SeriesLineOptions, SeriesLineOutcome } from "./ci-series.js";
export {
  dropAuditRowHmacConstraint,
  dropOAuthAuthMethodConstraint,
  dropSecretsNameHmacConstraint,
} from "./constraint-drops.js";
export type { SqlExecHandle } from "./constraint-drops.js";
export { sqliteErrorCode } from "./sqlite-error-code.js";
export { silenceAuditLines } from "./silence-audit-lines.js";
export { silenceTokenlessWarning, TOKENLESS_WARNING } from "./silence-tokenless-warning.js";
export { watchUnhandled } from "./watch-unhandled.js";
export { envProxyEnv, envProxySkipReason, probeEnvProxy, startProxyRecorder } from "./env-proxy.js";
export type { EnvProxyProbe, ProxyRecorder } from "./env-proxy.js";
export { answerLocalhost } from "./localhost-lookup.js";
export type { LocalhostResolver } from "./localhost-lookup.js";
export {
  connectInMemoryClient,
  connectModernInMemoryClient,
  inMemoryClientFor,
  invokeHandler,
} from "./mcp-in-memory.js";
export type {
  InMemoryMcpClient,
  InMemoryToolDescriptor,
  InMemoryToolResult,
} from "./mcp-in-memory.js";
