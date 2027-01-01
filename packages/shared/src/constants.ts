// ---------------------------------------------------------------------------
// Configuration constants
// ---------------------------------------------------------------------------

// -- Paths (relative names only — runtime resolution belongs in core/) -------

export const VAULT_DIR_NAME = ".harpoc";
export const VAULT_DB_NAME = "default.vault.db";
export const SESSION_FILE_NAME = "session.json";
export const CONFIG_FILE_NAME = "config.json";
export const AUDIT_DIR_NAME = "audit";

// -- Crypto: Argon2id --------------------------------------------------------

// RFC 9106 first recommended (high-security) profile: 2 GiB, t=1, p=4.
// The only adversary who ever faces the KDF is the offline at-rest attacker,
// and memory per guess is the entire margin; the latency cost is paid once
// per session under the 24 h ceiling.
export const ARGON2_MEMORY_COST = 2_097_152; // 2 GiB in KiB
export const ARGON2_TIME_COST = 1;
export const ARGON2_PARALLELISM = 4;
export const ARGON2_HASH_LENGTH = 32; // 256 bits
export const ARGON2_VERSION = 0x13; // v1.3
export const ARGON2_SALT_LENGTH = 16; // 128 bits

// -- Crypto: AES-256-GCM ----------------------------------------------------

export const AES_KEY_LENGTH = 32; // 256 bits
export const AES_IV_LENGTH = 12; // 96 bits
export const AES_TAG_LENGTH = 16; // 128 bits

// -- Certificate keys --------------------------------------------------------

export const CERT_KEY_ALGORITHMS = ["rsa", "ec", "ml-dsa"] as const;
export const CERT_RSA_BITS = [2048, 3072, 4096] as const;
export const CERT_EC_CURVES = ["P-256", "P-384"] as const;
export const CERT_ML_DSA_SETS = [44, 65, 87] as const;
export const DEFAULT_CERT_KEY = {
  algorithm: "ec",
  bits: 3072,
  curve: "P-384",
  parameterSet: 65,
} as const;
/** 256 KiB in UTF-8: the longest text of a private key that is read, whatever stands beside the key, and the longest `certificate_pem` a caller hands in. */
export const MAX_PEM_TEXT_BYTES = 262_144;

// -- The Harpoc CA -----------------------------------------------------------

/** The lifetime cap of the fallback, a CA without name constraints (design decision 2: short-lived). */
export const MAX_UNCONSTRAINED_CA_DAYS = 30;

// -- Post-quantum TLS --------------------------------------------------------

// Always set together: the group list alone still connects to a TLS 1.2 server.
export const PQ_TLS_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768";
export const PQ_TLS_MIN_VERSION = "TLSv1.3";

const PQ_TLS_GROUP_NAMES: ReadonlySet<unknown> = new Set(PQ_TLS_GROUPS.split(":"));

export function isPqTlsGroup(name: unknown): boolean {
  return PQ_TLS_GROUP_NAMES.has(name);
}

/** A group's name is recorded, and shown to a model, only as a plain word. */
export const TLS_GROUP_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

// -- AAD (Additional Authenticated Data) strings -----------------------------

export const AAD_VAULT_KEK = "vault-kek";
export const AAD_UNLOCK_KEY_WRAP = "vault-kek-unlock-key";
export const AAD_SESSION_KEK = "session-kek";
export const AAD_SESSION_JWT = "session-jwt";
export const AAD_SESSION_AUDIT = "session-audit";

/**
 * Row-bound AAD for audit detail (v2): binds the ciphertext to the row's
 * identity so a detail blob moved to another row fails authentication. All
 * inputs are known before the row is written.
 */
export function AAD_AUDIT_DETAIL_V2(
  eventType: string,
  timestamp: number,
  secretId: string | null,
): string {
  return `harpoc:audit-detail:v2|${eventType}|${timestamp}|${secretId ?? "-"}`;
}

/** Domain-separation label deriving the audit chain HMAC key from the audit key. */
export const AUDIT_CHAIN_KEY_LABEL = "harpoc:audit-chain-key";

/** Fixed genesis value seeding the first row's HMAC chain link. */
export const AUDIT_CHAIN_GENESIS = "harpoc:audit-chain:genesis:v1";

export function AAD_DEK_WRAP(secretId: string): string {
  return `dek-wrap:${secretId}`;
}

export function AAD_SECRET_PAYLOAD(secretId: string, version: number): string {
  return `secret-payload:${secretId}:${version}`;
}

export function AAD_NAME_ENCRYPTION(secretId: string): string {
  return `name-enc:${secretId}`;
}

export function AAD_METADATA(secretId: string): string {
  return `metadata:${secretId}`;
}

// -- Session -----------------------------------------------------------------

export const DEFAULT_SESSION_TTL_MS = 15 * 60 * 1_000; // 15 minutes
export const MAX_SESSION_TTL_MS = 24 * 60 * 60 * 1_000; // 24 hours
export const SESSION_SLIDE_INTERVAL_MS = 30 * 1_000; // 30 seconds
export const SESSION_CLEANUP_INTERVAL_MS = 30 * 1_000; // 30 seconds
export const SESSION_LOCK_STALE_MS = 10 * 1_000; // 10 seconds — a lock older than this was left by a dead process
export const SESSION_LOCK_POLL_MS = 25;
export const SESSION_PROTECTOR_TIMEOUT_MS = 90 * 1_000; // 90 seconds — above the built-in protectors' worst case, four keystore helper calls of 15 s

// -- Rate limits -------------------------------------------------------------

export const RATE_LIMIT_GLOBAL = 1_000; // per minute
export const RATE_LIMIT_PER_SECRET = 60; // per minute
export const RATE_LIMIT_AUTH_ATTEMPTS = 10;
export const RATE_LIMIT_AUTH_WINDOW_MS = 5 * 60 * 1_000; // 5 minutes
export const RATE_LIMIT_USE_SECRET = 120; // per minute
export const RATE_LIMIT_PROXY_REFUSALS = 60; // per window
export const RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS = 60_000; // 1 minute
export const MAX_PROXY_REFUSAL_OPERATION_CHARS = 300;

// -- Egress proxy ------------------------------------------------------------

export const PROXY_PEER_LOOKUP_TIMEOUT_MS = 2_000; // a read of /proc/net/tcp (and tcp6) longer than this is a fault
export const PROXY_PEER_LOOKUP_REPORT_MS = 60_000; // a lookup fault reaches the daemon's line at most once per this
export const MAX_PROXY_PASS_TUNNELS = 64; // open blind tunnels per principal
export const PROXY_PASS_TUNNEL_IDLE_MS = 600_000; // 10 minutes silent in both directions ends a blind tunnel
export const PROXY_PASS_TUNNEL_RECHECK_MS = 30_000; // a blind tunnel's admission is checked again before a byte past this
export const PROXY_UNTRUSTED_UID_REPORT_MS = 60_000; // a 407 from a uid no spec names reaches the daemon's line at most once per this, per uid
export const MAX_PROXY_UNTRUSTED_UID_REPORTS = 64; // uids remembered in the running window; a 407 past them is reported without its uid
export const PROXY_CREDENTIAL_REPORT_MS = 60_000; // a credential refused before its caller is admitted reaches the daemon's line at most once per this, per code
export const MAX_PROXY_PASS_DIAL_ADDRESSES = 4; // a blind tunnel dials at most this many of the addresses its floor validated
export const PROXY_PASS_DIAL_STAGGER_MS = 250; // a blind tunnel's next dial attempt starts after this without a connection
export const PROXY_CONNECT_HOLD_BYTES = 65_536; // a CONNECT's held bytes reaching this end its admission
export const PROXY_REFUSED_CONNECT_LINGER_MS = 10_000; // a refused CONNECT's socket is destroyed this long after its refusal
export const PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS = 5_000; // after a response an intercepted tunnel is held this long past the timeout its Keep-Alive advertises
export const MAX_PROXY_INTERCEPT_TUNNELS = 256; // open intercepted tunnels per principal
export const MAX_KEPT_RESPONSE_HEADER_ENTRIES = 32; // entries of a policy's kept_response_headers
export const MAX_KEPT_RESPONSE_HEADERS = 64; // names one record of a secret and principal keeps, and names it lists as omitted
export const MAX_KEPT_RESPONSE_HEADER_VALUE_BYTES = 1024; // a longer value is left out and its name listed as omitted
export const MAX_KEPT_RESPONSE_HEADER_BYTES = 8192; // a record's names and values together
export const MAX_PROXY_PATH_PREFIX_CHARS = 32; // a policy's proxy_path_prefix

// -- OAuth flows -------------------------------------------------------------

export const OAUTH_FLOW_RECHECK_MS = 5_000; // a running flow's secret is asked at this interval whether it still holds the flow's start

// -- Lockout -----------------------------------------------------------------

export const LOCKOUT_MAX_ATTEMPTS = 5;
export const LOCKOUT_DURATIONS_MS = [
  30 * 1_000, // 30 seconds
  5 * 60 * 1_000, // 5 minutes
  30 * 60 * 1_000, // 30 minutes
] as const;

// -- SQLite pragmas ----------------------------------------------------------

export const SQLITE_PRAGMAS = {
  journal_mode: "WAL",
  busy_timeout: 5_000,
  foreign_keys: "ON",
  synchronous: "FULL",
} as const;

// -- Vault defaults ----------------------------------------------------------

export const VAULT_VERSION = "1.5.0";
/**
 * The oldest `vault_version` this binary opens: v1.5 runs on
 * a single baseline schema and cannot upgrade a vault from the 1.0–1.4 line.
 * Stays at 1.5.0 while VAULT_VERSION advances through 1.5.x — a one-time
 * reset, not a stamp that must match.
 */
export const VAULT_VERSION_FLOOR = "1.5.0";
/**
 * The product version — what the MCP serverInfo and GET /health report, and
 * what `harpoc --version` prints before `+<build>` (the build: the commit's
 * first 12 digits, `.modified` after them for a tree that was not clean,
 * `nogit` or `unstamped`). Distinct from VAULT_VERSION (the format stamped
 * into a vault) and VAULT_VERSION_FLOOR (the oldest format this binary opens):
 * the three are equal strings at 1.5.0 and diverge the first time a release
 * changes nothing in the vault format. Pinned to every workspace manifest by
 * constants.test.ts.
 */
export const HARPOC_VERSION = "1.5.0";
export const VAULT_AUDIT_ENABLED = true;

// -- HTTP / use_secret defaults ----------------------------------------------

export const DEFAULT_HTTP_TIMEOUT_MS = 30_000; // 30 seconds
export const MAX_HTTP_RESPONSE_BYTES = 4_194_304; // 4 MiB — equals core's MAX_STRUCTURAL_CHARS, so a capped body never skips the structural redaction pass
export const MAX_REQUEST_BODY_BYTES = 4_194_304; // 4 MiB — the REST and MCP listeners' request-body cap
export const MAX_UNIX_SOCKET_PATH_BYTES = 107; // unix(7): Linux's sun_path is 108 bytes, the terminating NUL included — maxUnixSocketPathBytes's bound for every platform string but darwin and the three BSDs
export const MAX_UNIX_SOCKET_PATH_BYTES_DARWIN = 103; // unix(4) on darwin, FreeBSD, OpenBSD and NetBSD: sun_path is 104 bytes, the terminating NUL included

// -- Process execution / use_secret defaults ---------------------------------

export const DEFAULT_PROCESS_TIMEOUT_MS = 30_000; // 30 seconds
export const MAX_PROCESS_OUTPUT_BYTES = 1_048_576; // 1 MiB captured per stream
export const MAX_PROCESS_ARGS = 256;

// -- MCP proxy / use_secret defaults ------------------------------------------

export const DEFAULT_MCP_TIMEOUT_MS = 30_000; // per tools/call
export const MCP_INIT_TIMEOUT_MS = 15_000; // connect + initialize handshake
export const MCP_SHUTDOWN_TIMEOUT_MS = 5_000; // graceful close budget on session end
export const MCP_IDLE_TTL_MS = 10 * 60 * 1_000; // a downstream child no use has touched
export const MCP_IDLE_SWEEP_INTERVAL_MS = 30 * 1_000; // idle-sweep cadence
export const MAX_MCP_RESULT_BYTES = 1_048_576; // 1 MiB serialized tool result
export const MAX_MCP_STDERR_BYTES = 65_536; // capped downstream stderr ring (audit only)
// Two cuts of the ring's text, in UTF-16 code units (`String.prototype.slice`),
// each made behind the redaction and up to 9 units longer where a marker lies
// across it: the crash row's tail, the last units of the redacted text, and the
// wrapper-failure line, the first units of its first line. They chain — line ≤
// tail ≤ ring. The third link crosses units (the ring is bytes), conservative: a
// string decoded from the ring has at most as many code units as the ring has
// bytes. The line is the tightest of the three because it reaches the model and
// the REST client as message text and carries one head-anchored diagnostic
// line. Pinned in constants.test.ts.
export const MAX_MCP_CRASH_STDERR_TAIL_CHARS = 2_048; // the mcp.crash row's sanitized stderr tail
export const MAX_MCP_WRAPPER_FAILURE_CHARS = 512; // the job wrapper's own failure line in a connect's error text
export const MAX_MCP_STDOUT_BUFFER_BYTES = 4_194_304; // 4 MiB unframed downstream stdout

// -- Database / Git / SSH / use_secret defaults -------------------------------

export const DEFAULT_DB_TIMEOUT_MS = 30_000; // connect + query budget
export const DEFAULT_GIT_TIMEOUT_MS = 120_000; // clone/pull/push may be slow
export const DEFAULT_SSH_TIMEOUT_MS = 30_000; // remote command budget
export const SSH_BOOTSTRAP_TIMEOUT_MS = 120_000; // the ssh bootstrap's whole budget, under the session's idle window
export const SSH_BOOTSTRAP_CONNECT_TIMEOUT_SEC = 15; // the ssh bootstrap's ConnectTimeout
export const MAX_DB_ROWS = 10_000; // result-set row cap (flags truncated)
export const MAX_DB_RESULT_BYTES = 1_048_576; // 1 MiB serialized result set

// -- Token -------------------------------------------------------------------

export const MAX_TOKEN_TTL_MS = 24 * 60 * 60 * 1_000; // 24 hours

// -- Password ----------------------------------------------------------------

export const MIN_PASSWORD_LENGTH = 8;

// -- HKDF info strings for name indexing -------------------------------------

export const HKDF_INFO_NAME_INDEX = "name-index-v1";

// -- AAD for wrapped JWT/audit keys in vault_meta ----------------------------

export const AAD_WRAPPED_JWT_KEY = "wrapped-jwt-key";
export const AAD_WRAPPED_AUDIT_KEY = "wrapped-audit-key";

// -- AAD for OAuth encrypted fields (v1.1) -----------------------------------

export function AAD_OAUTH_CLIENT_ID(secretId: string): string {
  return `oauth-client-id:${secretId}`;
}

export function AAD_OAUTH_CLIENT_SECRET(secretId: string): string {
  return `oauth-client-secret:${secretId}`;
}

export function AAD_OAUTH_ACCESS_TOKEN(secretId: string): string {
  return `oauth-access-token:${secretId}`;
}

export function AAD_OAUTH_REFRESH_TOKEN(secretId: string): string {
  return `oauth-refresh-token:${secretId}`;
}

// -- AAD for certificate encrypted fields (v1.1) ------------------------------

export function AAD_CERT_PRIVATE_KEY(secretId: string): string {
  return `cert-private-key:${secretId}`;
}

export function AAD_CERT_ACME_ACCOUNT(secretId: string): string {
  return `cert-acme-account:${secretId}`;
}

// -- AAD for per-secret injection policy -------------------------------------

export function AAD_INJECTION_POLICY(secretId: string): string {
  return `injection-policy:${secretId}`;
}

// -- AAD for per-secret MCP server config -------------------------------------

export function AAD_MCP_SERVER_CONFIG(secretId: string): string {
  return `mcp-server-config:${secretId}`;
}

// -- AAD for per-secret connection config (database TLS / SSH host keys) -------

export function AAD_CONNECTION_CONFIG(secretId: string): string {
  return `connection-config:${secretId}`;
}

// -- Name constraints --------------------------------------------------------

export const MAX_NAME_LENGTH = 255;

// -- Agent governance (v1.4) --------------------------------------------------

export const AGENT_DESCRIPTION_MAX_LENGTH = 1024;
export const AGENT_OWNER_MAX_LENGTH = 255;
export const TOKEN_LABEL_MAX_LENGTH = 255;

// -- SMTP / IMAP / WebSocket / Docker registry / use_secret defaults (v1.3) --

export const MAX_SMTP_RECIPIENTS = 100;
export const MAX_SMTP_ATTACHMENTS = 16;
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MiB per file
export const MAX_ATTACHMENT_TOTAL_BYTES = 25 * 1024 * 1024; // 25 MiB per message
export const MAX_WS_COLLECT_MESSAGES = 100;
export const MAX_WS_COLLECT_WINDOW_MS = 300_000; // 5 minutes
export const DEFAULT_WS_COLLECT_WINDOW_MS = 30_000; // 30 seconds
export const MAX_DOCKER_TIMEOUT_MS = 1_800_000; // 30 minutes
/**
 * The client deadline of a use over REST: the longest action budget the use schema admits
 * (docker, 30 min) plus a minute for the route's own work.
 */
export const REST_USE_CLIENT_TIMEOUT_MS = MAX_DOCKER_TIMEOUT_MS + 60_000;
export const REST_CONNECT_TIMEOUT_MS = 10_000; // the SDK client's connect bound over REST, undici's default
export const DEFAULT_DOCKER_TIMEOUT_MS = 300_000;
export const DEFAULT_SMTP_TLS_PORT = 465;
export const DEFAULT_SMTP_STARTTLS_PORT = 587;
export const DEFAULT_IMAP_PORT = 993;
export const DEFAULT_SMTP_SECURITY = "tls";
export const DEFAULT_IMAP_MAILBOX = "INBOX";
export const MAX_IMAP_FETCH_UIDS = 100;

// -- SFTP render ---------------------------------------------------------------

export const MAX_RENDER_ENTRIES = 16;
export const MAX_RENDER_TEMPLATE_BYTES = 16_384;
export const MAX_RENDER_SLOT_OCCURRENCES = 16;
export const MAX_RENDER_APPROVALS = 32;
export const MAX_RENDER_HOST_KEYS = 8;
export const MAX_RENDER_VALUE_BYTES = 65_536;
export const MAX_RENDER_PATH_BYTES = 4096;
export const MAX_RENDER_PATH_SEGMENT_BYTES = 200;
export const RENDER_SLOT_LIMIT_PER_MINUTE = 120;
export const RENDER_CONNECT_TIMEOUT_SEC = 15;

// -- Output sanitization ------------------------------------------------------

/**
 * Shortest credential fragment (a username half) worth redacting — shorter ones
 * would shred unrelated output. One floor for every injector.
 */
export const MIN_REDACTABLE_FRAGMENT = 3;
