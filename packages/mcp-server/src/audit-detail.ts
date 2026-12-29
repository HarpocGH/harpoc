import type { CertificateStatus, ExpiringCertificateInfo } from "@harpoc/shared";
import {
  AuditEventType,
  InjectionType,
  OAuthGrantType,
  OAuthProviderPreset,
  ResponseMode,
  TLS_GROUP_NAME_PATTERN,
  isErrorCode,
  isValidHandle,
  isValidName,
  parseBackupFileName,
  proxyPathPrefixSchema,
} from "@harpoc/shared";

/** What a key's test reads of the row beside the value: its event type and whether it names a stored secret. */
export interface ModelAuditRow {
  event_type: string;
  secret_id: string | null;
  detail: unknown;
}

export type DetailTest = (value: unknown, row: ModelAuditRow) => boolean;

const TOKEN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA256_FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;

const AGENT_GOVERNANCE_TYPES: ReadonlySet<string> = new Set([
  AuditEventType.AGENT_REGISTER,
  AuditEventType.AGENT_UPDATE,
  AuditEventType.AGENT_ACTIVATE,
  AuditEventType.AGENT_DEACTIVATE,
  AuditEventType.AGENT_DELETE,
]);

const code: DetailTest = (value) => isErrorCode(value);
const token: DetailTest = (value) => typeof value === "string" && TOKEN.test(value);
const finite: DetailTest = (value) => typeof value === "number" && Number.isFinite(value);
const flag: DetailTest = (value) => typeof value === "boolean";
const id: DetailTest = (value) => typeof value === "string" && UUID.test(value);
const fingerprint: DetailTest = (value) =>
  typeof value === "string" && SHA256_FINGERPRINT.test(value);
const tlsGroup: DetailTest = (value) =>
  typeof value === "string" && TLS_GROUP_NAME_PATTERN.test(value);
const status: DetailTest = (value, row) => finite(value, row) || token(value, row);
const storedHandle: DetailTest = (value, row) =>
  typeof row.secret_id === "string" && typeof value === "string" && isValidHandle(value);
const agentName: DetailTest = (value, row) =>
  AGENT_GOVERNANCE_TYPES.has(row.event_type) && typeof value === "string" && isValidName(value);
const vaultBackupName: DetailTest = (value) =>
  typeof value === "string" && parseBackupFileName(value) !== null;
const pathPrefix: DetailTest = (value) => proxyPathPrefixSchema.safeParse(value).success;

/** A word of the closed set `vocabulary` names. */
function oneOf(vocabulary: Readonly<Record<string, string>>): DetailTest {
  const words: ReadonlySet<unknown> = new Set(Object.values(vocabulary));
  return (value) => words.has(value);
}

/**
 * Every key of an audit row's `detail` the model reads, each with its value's
 * test; a key left out of this list, or added to a row later, is dropped.
 */
export const MODEL_DETAIL_KEYS: Readonly<Record<string, DetailTest>> = Object.freeze({
  error: code,
  status,
  action: token,
  config: token,
  context: token,
  database_tls: token,
  drop_in: token,
  fs_isolation_mechanism: token,
  grant_type: oneOf(OAuthGrantType),
  injection_type: oneOf(InjectionType),
  interface: token,
  isolation_mechanism: token,
  key: token,
  mail_tls: token,
  mark: token,
  operation: token,
  outcome: token,
  policy: token,
  policy_mode: token,
  principal_type: token,
  provider: oneOf(OAuthProviderPreset),
  reason: token,
  requested_mode: oneOf(ResponseMode),
  required_permission: token,
  required_policy: token,
  response_mode: token,
  signal: token,
  tls_group: tlsGroup,
  tls_version: oneOf({ TLS_1_2: "TLSv1.2", TLS_1_3: "TLSv1.3" }),
  transport: token,
  tree_kill: token,
  trigger: token,
  trusted_by: token,
  written: token,
  args_count: finite,
  attachment_total_bytes: finite,
  command_count: finite,
  env_count: finite,
  exit_code: finite,
  expires_at: finite,
  host_count: finite,
  kept_response_header_count: finite,
  known_hosts_count: finite,
  local_dir_count: finite,
  mark_at: finite,
  new_expires_at: finite,
  not_after: finite,
  pid: finite,
  port: finite,
  received: finite,
  recipient_count: finite,
  removed_grants: finite,
  response_header_count: finite,
  revoked_tokens: finite,
  row_count: finite,
  sent: finite,
  uid: finite,
  uid_count: finite,
  uptime_ms: finite,
  url_count: finite,
  acme: flag,
  acme_account: flag,
  began: flag,
  ca_pinned: flag,
  deleted: flag,
  fs_isolation: flag,
  has_database: flag,
  has_git: flag,
  has_http: flag,
  has_mail: flag,
  has_refresh_token: flag,
  has_ssh: flag,
  imap_read_only: flag,
  is_error: flag,
  network_isolation: flag,
  plain_http: flag,
  pq_key_exchange: flag,
  proxy: flag,
  replaced: flag,
  resumed: flag,
  rotation: flag,
  sanitized: flag,
  secret_ended: flag,
  spawn_failed: flag,
  ssh_agent_socket: flag,
  strict_tree_exit: flag,
  sudoers: flag,
  timed_out: flag,
  tls_opt_out: flag,
  tokenless: flag,
  truncated: flag,
  tty_prompt: flag,
  unconstrained: flag,
  jti: id,
  policy_id: id,
  key_fingerprint: fingerprint,
  handle: storedHandle,
  name: agentName,
  file: vaultBackupName,
  proxy_path_prefix: pathPrefix,
});

/** The row's `detail` as the model reads it: the listed keys whose value passes the key's test; null for a detail that is no object. */
export function modelAuditDetail(row: ModelAuditRow): Record<string, unknown> | null {
  const { detail } = row;
  if (typeof detail !== "object" || detail === null || Array.isArray(detail)) return null;
  const kept: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(detail)) {
    if (!Object.hasOwn(MODEL_DETAIL_KEYS, key)) continue;
    if ((MODEL_DETAIL_KEYS[key] as DetailTest)(value, row)) kept[key] = value;
  }
  return kept;
}

export type ModelCertificateStatus = Pick<
  CertificateStatus,
  "secret_id" | "not_before" | "not_after" | "auto_renew" | "renewal_status"
>;

/** `renew_certificate`'s answer, its fields picked by name. */
export function modelCertificateStatus(status: CertificateStatus): ModelCertificateStatus {
  return {
    secret_id: status.secret_id,
    not_before: status.not_before,
    not_after: status.not_after,
    auto_renew: status.auto_renew,
    renewal_status: status.renewal_status,
  };
}

export type ModelNearingCertificate = Pick<
  ExpiringCertificateInfo,
  | "handle"
  | "name"
  | "project"
  | "not_after"
  | "auto_renew"
  | "renew_before_days"
  | "renewal_status"
>;

/** A `check_secret_health` entry of a certificate nearing renewal, its fields picked by name. */
export function modelNearingCertificate(item: ExpiringCertificateInfo): ModelNearingCertificate {
  return {
    handle: item.handle,
    name: item.name,
    project: item.project,
    not_after: item.not_after,
    auto_renew: item.auto_renew,
    renew_before_days: item.renew_before_days,
    renewal_status: item.renewal_status,
  };
}
