import { z } from "zod";

import {
  AGENT_DESCRIPTION_MAX_LENGTH,
  AGENT_OWNER_MAX_LENGTH,
  CERT_EC_CURVES,
  CERT_KEY_ALGORITHMS,
  CERT_ML_DSA_SETS,
  CERT_RSA_BITS,
  DEFAULT_CERT_KEY,
  DEFAULT_DOCKER_TIMEOUT_MS,
  DEFAULT_IMAP_MAILBOX,
  DEFAULT_SMTP_SECURITY,
  DEFAULT_WS_COLLECT_WINDOW_MS,
  MAX_DOCKER_TIMEOUT_MS,
  MAX_IMAP_FETCH_UIDS,
  MAX_KEPT_RESPONSE_HEADER_ENTRIES,
  MAX_NAME_LENGTH,
  MAX_PEM_TEXT_BYTES,
  MAX_PROCESS_ARGS,
  MAX_PROXY_PATH_PREFIX_CHARS,
  MAX_RENDER_APPROVALS,
  MAX_RENDER_ENTRIES,
  MAX_RENDER_HOST_KEYS,
  MAX_RENDER_SLOT_OCCURRENCES,
  MAX_RENDER_TEMPLATE_BYTES,
  MAX_SMTP_ATTACHMENTS,
  MAX_SMTP_RECIPIENTS,
  MAX_WS_COLLECT_MESSAGES,
  MAX_WS_COLLECT_WINDOW_MS,
} from "./constants.js";
import { MAX_DATE_MILLIS } from "./date-millis.js";
import { isDecimalInteger } from "./decimal-integer.js";
import { isValidHandle } from "./handle.js";
import { isLoopbackSshHost, LOOPBACK_URL_HOSTS } from "./host-allowlist.js";
import { isValidRecipientPattern } from "./recipient-pattern.js";
import { isNormalRemotePath, utf8ByteLength } from "./render-entry.js";
import { parseRenderTemplate } from "./render-template.js";
import type { RenderTemplateGrammar } from "./render-template.js";
import { SSH_HOST_KEY_TYPES, SSH_INSTALL_KEY_TYPES, sshKeyLineType } from "./ssh-key-line.js";
import {
  ActionType,
  AuditEventType,
  DatabaseEngine,
  FollowRedirects,
  GitOperation,
  InjectionType,
  McpProtocolRevision,
  McpTransport,
  OAuthGrantType,
  OAuthProviderPreset,
  Permission,
  PrincipalType,
  ResponseMode,
  SecretStatus,
  SecretType,
  TokenPrincipalType,
  VaultState,
} from "./types.js";

// ---------------------------------------------------------------------------
// Single source of truth: every externally-supplied shape (REST bodies, MCP
// tool inputs, CLI args, files read from disk) is validated against a schema
// below, and its TypeScript type is derived from that schema via z.infer —
// the validator and the type cannot drift apart. Enum value sets come from
// the const objects in types.ts, which the z.enum schemas are built from.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Enum schemas (derived from const objects in types.ts)
// ---------------------------------------------------------------------------

const secretTypeValues = Object.values(SecretType) as [SecretType, ...SecretType[]];
export const secretTypeSchema = z.enum(secretTypeValues);

const secretStatusValues = Object.values(SecretStatus) as [SecretStatus, ...SecretStatus[]];
export const secretStatusSchema = z.enum(secretStatusValues);

const permissionValues = Object.values(Permission) as [Permission, ...Permission[]];
export const permissionSchema = z.enum(permissionValues);

/** A policy's or a token's permission list as the store keeps it — a JSON column, read strictly. */
export const permissionListSchema = z.array(permissionSchema);
/** A token's per-secret allowlist column: secret ids, never an empty string. */
export const secretIdListSchema = z.array(z.string().min(1));

const auditEventTypeValues = Object.values(AuditEventType) as [AuditEventType, ...AuditEventType[]];
export const auditEventTypeSchema = z.enum(auditEventTypeValues);

const principalTypeValues = Object.values(PrincipalType) as [PrincipalType, ...PrincipalType[]];
export const principalTypeSchema = z.enum(principalTypeValues);

const tokenPrincipalTypeValues = Object.values(TokenPrincipalType) as [
  TokenPrincipalType,
  ...TokenPrincipalType[],
];
export const tokenPrincipalTypeSchema = z.enum(tokenPrincipalTypeValues);

const injectionTypeValues = Object.values(InjectionType) as [InjectionType, ...InjectionType[]];
export const injectionTypeSchema = z.enum(injectionTypeValues);

const followRedirectsValues = Object.values(FollowRedirects) as [
  FollowRedirects,
  ...FollowRedirects[],
];
export const followRedirectsSchema = z.enum(followRedirectsValues);

const responseModeValues = Object.values(ResponseMode) as [ResponseMode, ...ResponseMode[]];
export const responseModeSchema = z.enum(responseModeValues);

const vaultStateValues = Object.values(VaultState) as [VaultState, ...VaultState[]];
export const vaultStateSchema = z.enum(vaultStateValues);

// ---------------------------------------------------------------------------
// Handle schema
// ---------------------------------------------------------------------------

export const handleSchema = z.string().refine(isValidHandle, { message: "Invalid secret handle" });

/**
 * SMTP recipient allowlist pattern: an exact
 * address or a `*@domain` wildcard. See `recipient-pattern.ts` for match
 * semantics.
 */
export const recipientPatternSchema = z
  .string()
  .max(320)
  .refine(isValidRecipientPattern, { message: "Invalid recipient pattern" });

// ---------------------------------------------------------------------------
// Injection config schema
// ---------------------------------------------------------------------------

export const injectionConfigSchema = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal(InjectionType.BEARER) }),
  z.strictObject({ type: z.literal(InjectionType.BASIC_AUTH) }),
  z.strictObject({
    type: z.literal(InjectionType.HEADER),
    header_name: z
      .string()
      .min(1)
      .regex(/^(?!__proto__$)[a-zA-Z0-9\-_]+$/, "Invalid header name characters"),
  }),
  z.strictObject({
    type: z.literal(InjectionType.QUERY),
    query_param: z.string().min(1),
  }),
]);

/** How a secret value is injected into an HTTP request. */
export type InjectionConfig = z.infer<typeof injectionConfigSchema>;

// ---------------------------------------------------------------------------
// Input validation schemas (API boundaries: REST bodies, MCP inputs, CLI args)
// ---------------------------------------------------------------------------

const namePattern = z
  .string()
  .regex(/^[a-zA-Z0-9_-]+$/, "Invalid name format")
  .max(MAX_NAME_LENGTH);

/** Agent name: same charset/length as other resource names (`namePattern`). */
export const agentNameSchema = namePattern;

export const createSecretInputSchema = z.strictObject({
  name: namePattern,
  type: secretTypeSchema,
  project: namePattern.optional(),
  value: z.base64().optional(),
  expires_at: z.number().int().positive().max(MAX_DATE_MILLIS).optional(),
});

/**
 * Create-secret request body (wire shape): the binary secret value travels
 * base64-encoded; `expires_at` is epoch milliseconds.
 */
export type CreateSecretRequest = z.infer<typeof createSecretInputSchema>;

/**
 * Rotate-secret request body. The value is validated exactly like the create
 * route's: `Buffer.from(value, "base64")` silently discards invalid characters,
 * so a truthiness check alone let a malformed value irreversibly rotate the
 * credential to garbage while the API answered 200. Unlike the create
 * route's, where `""` means "no value", an empty value is refused: it decodes
 * to zero bytes and would rotate the credential to nothing.
 */
export const rotateSecretInputSchema = z.strictObject({
  value: z.base64().min(1),
});

export type RotateSecretRequest = z.infer<typeof rotateSecretInputSchema>;

export const httpMethodSchema = z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);

export type HttpMethod = z.infer<typeof httpMethodSchema>;

// ---------------------------------------------------------------------------
// use_secret action schemas (thesis §4.5: two-mechanism injection taxonomy)
// ---------------------------------------------------------------------------

/**
 * URL whose scheme must be http(s). Not https-only at the schema layer:
 * core's validateUrl legitimately allows loopback HTTP and the schema must
 * never be stricter than the enforcement layer it fronts — but javascript:,
 * file:, ftp: et al. are rejected at the boundary instead of one layer down.
 */
const httpishUrlSchema = z.url().refine((value) => /^https?:\/\//i.test(value), {
  message: "URL scheme must be http or https",
});

const MAX_HTTP_HEADER_COUNT = 64;
const MAX_HTTP_HEADER_VALUE_LENGTH = 8192;

/**
 * Caller-supplied HTTP headers: names share the injection header_name charset,
 * values are capped and must not smuggle CR/LF/NUL (header-injection defense
 * at the boundary, even though undici also refuses them).
 */
const httpHeadersSchema = z
  .record(
    z
      .string()
      .min(1)
      .max(256)
      .regex(/^[a-zA-Z0-9\-_]+$/, "Invalid header name characters"),
    z
      .string()
      .max(MAX_HTTP_HEADER_VALUE_LENGTH)
      .refine((value) => !/[\r\n\0]/.test(value), {
        message: "Header value must not contain CR, LF or NUL",
      }),
  )
  .refine((headers) => Object.keys(headers).length <= MAX_HTTP_HEADER_COUNT, {
    message: `At most ${MAX_HTTP_HEADER_COUNT} headers are allowed`,
  });

/**
 * HTTP action — request-mediated injection. The vault assembles an outbound
 * HTTP request with the credential placed in a structured field.
 */
export const httpActionSchema = z.strictObject({
  type: z.literal(ActionType.HTTP),
  method: httpMethodSchema,
  url: httpishUrlSchema,
  headers: httpHeadersSchema.optional(),
  body: z.string().optional(),
  injection: injectionConfigSchema,
  follow_redirects: followRedirectsSchema.optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
  response_mode: responseModeSchema.optional(),
});

export type HttpAction = z.infer<typeof httpActionSchema>;

/**
 * Process action — process-mediated injection. The vault spawns a subprocess
 * with the credential placed in its environment under `env_var`. The command
 * and args are passed as data; no shell interpretation is performed.
 */
export const processActionSchema = z.strictObject({
  type: z.literal(ActionType.PROCESS),
  command: z.string().min(1).max(4096),
  args: z.array(z.string().max(4096)).max(MAX_PROCESS_ARGS).optional(),
  working_directory: z.string().min(1).max(4096).optional(),
  env_var: z
    .string()
    .min(1)
    .regex(/^(?!__proto__$)[A-Za-z_][A-Za-z0-9_]*$/, "Invalid environment variable name"),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

export type ProcessAction = z.infer<typeof processActionSchema>;

/**
 * MCP action — the vault acts as a transparent MCP proxy, forwarding a single
 * tool call to the downstream MCP server named by `server`. The transport and
 * launch/endpoint configuration come from the secret's McpServerConfig (trusted
 * admin path), never from the action.
 */
export const mcpActionSchema = z.strictObject({
  type: z.literal(ActionType.MCP),
  server: z
    .string()
    .regex(/^[a-zA-Z0-9_-]+$/, "Invalid server name format")
    .max(MAX_NAME_LENGTH),
  tool: z.string().min(1).max(MAX_NAME_LENGTH),
  arguments: z.record(z.string(), z.unknown()).optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

export type McpAction = z.infer<typeof mcpActionSchema>;

const databaseEngineValues = Object.values(DatabaseEngine) as [DatabaseEngine, ...DatabaseEngine[]];
export const databaseEngineSchema = z.enum(databaseEngineValues);

const gitOperationValues = Object.values(GitOperation) as [GitOperation, ...GitOperation[]];
export const gitOperationSchema = z.enum(gitOperationValues);

/** Host or host:port (no scheme). IPv6 literals are out of scope — use a hostname. */
const hostPattern = z
  .string()
  .min(1)
  .max(2048)
  .regex(/^[a-zA-Z0-9._-]+(:\d{1,5})?$/, "Invalid host format")
  .refine(
    (value) => {
      const colon = value.lastIndexOf(":");
      if (colon < 0) return true;
      const port = parseInt(value.slice(colon + 1), 10);
      return port >= 1 && port <= 65_535;
    },
    { message: "Port must be between 1 and 65535" },
  );

const SQL_DATABASE_ENGINES: readonly DatabaseEngine[] = [
  DatabaseEngine.POSTGRESQL,
  DatabaseEngine.MYSQL,
];

/**
 * Database action shape — request-mediated injection. The vault assembles the
 * connection string in-process (the credential is the secret, `user:password`),
 * connects with TLS by default, executes the query/command and returns the
 * result set. `host` may embed a port (`host:port`); an explicit `port`
 * overrides it.
 *
 * Bare (no cross-field refinement) so it can sit as a `z.discriminatedUnion`
 * member in `useSecretActionSchema` with the cross-field rule defined once
 * and applied at the union (under zod 3 a `superRefine`-wrapped member had
 * no `.shape` and `discriminatedUnion` threw at construction; zod 4 returns
 * the object itself, and the member stays bare for the single definition).
 * The engine/query/command cross-field matrix lives in `refineDatabaseAction`
 * below, applied both to the standalone export (`databaseActionSchema`) and,
 * via the same function reference, to the outer union's `superRefine`.
 */
const bareDatabaseActionSchema = z.strictObject({
  type: z.literal(ActionType.DATABASE),
  engine: databaseEngineSchema,
  host: hostPattern,
  port: z.number().int().positive().max(65_535).optional(),
  database: z
    .string()
    .min(1)
    .max(255)
    .regex(/^[a-zA-Z0-9_.$-]+$/, "Invalid database name"),
  query: z.string().min(1).max(1_000_000).optional(),
  params: z.array(z.unknown()).max(1_000).optional(),
  command: z
    .union([z.array(z.string().max(65_536)).min(1).max(1_000), z.record(z.string(), z.unknown())])
    .optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

type BareDatabaseAction = z.infer<typeof bareDatabaseActionSchema>;

/**
 * `engine` selects one of two disjoint dispatch shapes (schema-level, like
 * the cert `--bits`/`--curve` pairing rule): `postgresql`/`mysql` require
 * `query` (+ optional `params`) and refuse `command`; `redis` requires
 * `command` as a string array (the command name plus its arguments — never
 * inline protocol text) plus a `database` that is a decimal integer index
 * (redis `SELECT` takes a number, so a name could only ever be dropped), and
 * refuses `query`/`params`; `mongodb` requires `command` as a document
 * (runCommand-style) and refuses `query`/`params`.
 * `query` is schema-optional so the object shape stays a single type across
 * all four engines, but every existing `{engine: "postgresql"|"mysql",
 * query, params}` caller remains valid — the refinement requires exactly
 * what was always required for those two engines.
 */
function refineDatabaseAction(data: BareDatabaseAction, ctx: z.RefinementCtx): void {
  if (SQL_DATABASE_ENGINES.includes(data.engine)) {
    if (!data.query) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "query is required for this engine",
        path: ["query"],
      });
    }
    if (data.command !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "command is not allowed for this engine",
        path: ["command"],
      });
    }
    return;
  }

  if (data.engine === DatabaseEngine.REDIS) {
    if (!Array.isArray(data.command)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "command must be a string array for redis",
        path: ["command"],
      });
    }
    if (!isDecimalInteger(data.database)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "database must be a non-negative integer index for redis",
        path: ["database"],
      });
    }
  } else if (data.engine === DatabaseEngine.MONGODB) {
    if (data.command === undefined || Array.isArray(data.command)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "command must be a document for mongodb",
        path: ["command"],
      });
    }
  }

  if (data.query !== undefined) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "query is not allowed for this engine",
      path: ["query"],
    });
  }
  if (data.params !== undefined) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "params is not allowed for this engine",
      path: ["params"],
    });
  }
}

export const databaseActionSchema = bareDatabaseActionSchema.superRefine(refineDatabaseAction);

export type DatabaseAction = z.infer<typeof databaseActionSchema>;

/**
 * Git action — request-mediated over HTTPS (credential helper) or process-mediated
 * over SSH (ephemeral ssh-agent), selected by the `repository` transport. The
 * credential never appears in the command output or the agent's context.
 * `refspecs` (a fetch's remote refs, `refs/heads/…` or `refs/tags/…`) is shape
 * only here: its grammar and its refusal on every other operation are the
 * injector's, which every caller path reaches.
 */
export const gitActionSchema = z.strictObject({
  type: z.literal(ActionType.GIT),
  operation: gitOperationSchema,
  repository: z.string().min(1).max(2048),
  args: z.array(z.string().max(4096)).max(MAX_PROCESS_ARGS).optional(),
  refspecs: z.array(z.string().min(1).max(1024)).min(1).max(64).optional(),
  working_directory: z.string().min(1).max(4096).optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

export type GitAction = z.infer<typeof gitActionSchema>;

/** Host charset shared by the SSH and SFTP process-mediated contexts. */
const sshHostSchema = z
  .string()
  .min(1)
  .max(255)
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, "Invalid host format");

/** User charset shared by the SSH and SFTP process-mediated contexts. */
const sshUserSchema = z
  .string()
  .min(1)
  .max(255)
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, "Invalid user format");

const sshHostKeyLineSchema = z
  .string()
  .refine((line) => sshKeyLineType(line, SSH_HOST_KEY_TYPES) !== null, {
    message: `Invalid host key: one of ${SSH_HOST_KEY_TYPES.join(", ")}, one space and its base64 key, nothing else`,
  });
const sshInstallKeyLineSchema = z
  .string()
  .refine((line) => sshKeyLineType(line, SSH_INSTALL_KEY_TYPES) !== null, {
    message: `Invalid public key: one of ${SSH_INSTALL_KEY_TYPES.join(", ")}, one space and its base64 key, nothing else`,
  });

/**
 * SSH action — process-mediated injection. Without `operation` the vault spawns
 * `ssh` with the private key served through an ephemeral ssh-agent (signatures
 * only, key never on disk) and strict host-key verification against the pinned
 * known_hosts. With `operation: "bootstrap"` the vault logs in once by the
 * stored password and installs `public_key`: no command, no ssh
 * option and no `timeout_ms` — the budget is the vault's.
 *
 * A non-22 `port` is pinned by OpenSSH's own `[host]:port` known_hosts form,
 * which OpenSSH looks up first; absent that entry it falls back to the
 * bare-host line when its key matches ("found matching key w/out port"), so a
 * bare pin binds a non-22 port too. The operator stores the line; the vault
 * never rewrites a pin.
 *
 * Bare for the `discriminatedUnion`-member reason `bareSftpActionSchema`
 * documents; the two shapes are `refineSshAction`'s.
 */
const bareSshActionSchema = z.strictObject({
  type: z.literal(ActionType.SSH),
  host: sshHostSchema,
  user: sshUserSchema,
  port: z.number().int().min(1).max(65_535).optional(),
  command: z.string().min(1).max(65_536).optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
  operation: z.literal("bootstrap").optional(),
  public_key: sshInstallKeyLineSchema.optional(),
  sudoers: z.boolean().optional(),
});

type BareSshAction = z.infer<typeof bareSshActionSchema>;

/** The `ssh` action without `operation`: today's shape, a command on the host. */
export type SshAction = Omit<BareSshAction, "command" | "operation" | "public_key" | "sudoers"> & {
  command: string;
  operation?: undefined;
  public_key?: undefined;
  sudoers?: undefined;
};

/** The `ssh` action with `operation: "bootstrap"`: the first login by the stored password. */
export type SshBootstrapAction = Omit<
  BareSshAction,
  "command" | "timeout_ms" | "operation" | "public_key"
> & {
  operation: "bootstrap";
  public_key: string;
  command?: undefined;
  timeout_ms?: undefined;
};

const SSH_COMMAND_ONLY_KEYS = ["command", "timeout_ms"] as const;
const SSH_BOOTSTRAP_ONLY_KEYS = ["operation", "public_key", "sudoers"] as const;

/**
 * The two shapes of the one `ssh` member, with the issues their two strict
 * objects would raise: a key of the other shape is unrecognized, the shape's
 * required key (`command`, `public_key`) is missing.
 */
function refineSshAction(data: BareSshAction, ctx: z.RefinementCtx): void {
  const bootstrap = data.operation !== undefined;
  const stray = (bootstrap ? SSH_COMMAND_ONLY_KEYS : SSH_BOOTSTRAP_ONLY_KEYS).filter(
    (key) => data[key] !== undefined,
  );
  if (stray.length > 0) {
    ctx.addIssue({ code: "unrecognized_keys", keys: [...stray], path: [], input: data });
  }
  const required = bootstrap ? "public_key" : "command";
  if (data[required] === undefined) {
    ctx.addIssue({ code: "invalid_type", expected: "string", input: undefined, path: [required] });
  }
}

function isSshActionShape(
  data: BareSshAction,
): data is BareSshAction & (SshAction | SshBootstrapAction) {
  return data.operation === undefined
    ? data.command !== undefined && data.public_key === undefined && data.sudoers === undefined
    : data.public_key !== undefined && data.command === undefined && data.timeout_ms === undefined;
}

/** Runs only where every check before it passed: it narrows the inferred type and adds no issue. */
const NARROW_ONLY = {
  when: (payload: { issues: readonly unknown[] }) => payload.issues.length === 0,
};

export const sshActionSchema = bareSshActionSchema
  .superRefine(refineSshAction)
  .refine(isSshActionShape, NARROW_ONLY);

// ---------------------------------------------------------------------------
// v1.3 extended-context action schemas (thesis-aligned)
// ---------------------------------------------------------------------------

const emailAddressSchema = z.email().max(320);

const SMTP_ENVELOPE_HEADER_NAMES = new Set([
  "from",
  "to",
  "cc",
  "bcc",
  "subject",
  "content-type",
  "mime-version",
  "date",
  "message-id",
]);

/** RFC 5322 § 3.6.8 `ftext`: printable US-ASCII except ':' — no whitespace, no CR/LF, no colon. */
const HEADER_FIELD_NAME = /^[!-9;-~]+$/;

/**
 * Caller-supplied SMTP headers: deny-listed against the envelope and
 * structural headers the vault assembles itself, so the audited envelope
 * (from/to/subject) and the wire headers can never diverge. Matched
 * case-insensitively — header names are case-insensitive per RFC 5322.
 */
const smtpHeadersSchema = z
  .record(
    z.string().min(1).max(256).regex(HEADER_FIELD_NAME, "Invalid header field name"),
    z.string().max(8192),
  )
  .refine(
    (headers) =>
      Object.keys(headers).every((k) => !SMTP_ENVELOPE_HEADER_NAMES.has(k.toLowerCase())),
    { message: "Header shadows an envelope or structural field" },
  );

/**
 * True if `value` contains any C0 control character (including CR/LF/NUL) —
 * a path-traversal / batch-injection defense at the schema boundary. Written
 * as a char-code scan rather than a `[\x00-\x1f]` regex class, which ESLint's
 * `no-control-regex` flags.
 */
function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) <= 0x1f) return true;
  }
  return false;
}

/** Absolute path (POSIX or Windows drive-letter), no control characters or newlines. */
const attachmentPathSchema = z
  .string()
  .min(1)
  .max(4096)
  .refine((p) => !hasControlCharacters(p), {
    message: "Path must not contain control characters",
  })
  .refine((p) => /^(\/|[a-zA-Z]:[\\/])/.test(p), {
    message: "Attachment path must be absolute",
  });

/** One SMTP attachment: an absolute file path plus optional wire metadata. */
export const smtpAttachmentSchema = z.strictObject({
  path: attachmentPathSchema,
  filename: z.string().min(1).max(255).optional(),
  content_type: z.string().min(1).max(255).optional(),
});

/**
 * SMTP action shape — request-mediated injection. The vault dials the mail
 * server, authenticates (secret value `username:password`; an OAuth-type
 * handle switches to XOAUTH2) and assembles + sends the message; the client
 * never authors MIME. `port` defaults per `security` (465 for `tls`, 587 for
 * `starttls`) at the connection layer, not in this schema. Attachment byte
 * caps (`MAX_ATTACHMENT_BYTES`/`MAX_ATTACHMENT_TOTAL_BYTES`) are enforced in
 * core — the schema cannot see file sizes before reading them.
 *
 * Bare (no cross-field refinement) for the same `discriminatedUnion`-member
 * reason `bareDatabaseActionSchema` documents above; the at-least-one-of
 * text/html and total-recipient-count rules live in `refineSmtpAction`.
 */
const bareSmtpActionSchema = z.strictObject({
  type: z.literal(ActionType.SMTP),
  host: hostPattern,
  port: z.number().int().positive().max(65_535).optional(),
  security: z.enum(["tls", "starttls"]).optional().default(DEFAULT_SMTP_SECURITY),
  from: emailAddressSchema,
  to: z.array(emailAddressSchema).min(1).max(MAX_SMTP_RECIPIENTS),
  cc: z.array(emailAddressSchema).max(MAX_SMTP_RECIPIENTS).optional(),
  bcc: z.array(emailAddressSchema).max(MAX_SMTP_RECIPIENTS).optional(),
  subject: z.string().min(1).max(998),
  text: z.string().optional(),
  html: z.string().optional(),
  headers: smtpHeadersSchema.optional(),
  attachments: z.array(smtpAttachmentSchema).max(MAX_SMTP_ATTACHMENTS).optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

type BareSmtpAction = z.infer<typeof bareSmtpActionSchema>;

/** At least one of `text`/`html` is required; `to`+`cc`+`bcc` together stay within the recipient cap. */
function refineSmtpAction(data: BareSmtpAction, ctx: z.RefinementCtx): void {
  if (!data.text && !data.html) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "at least one of text or html is required",
      path: ["text"],
    });
  }
  const recipientCount = data.to.length + (data.cc?.length ?? 0) + (data.bcc?.length ?? 0);
  if (recipientCount > MAX_SMTP_RECIPIENTS) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: `At most ${MAX_SMTP_RECIPIENTS} recipients (to + cc + bcc) are allowed`,
      path: ["to"],
    });
  }
}

export const smtpActionSchema = bareSmtpActionSchema.superRefine(refineSmtpAction);

export type SmtpAction = z.infer<typeof smtpActionSchema>;

/** Closed IMAP flag vocabulary — matches the client-authored subset only. */
export const imapFlagSchema = z.enum(["\\Seen", "\\Flagged", "\\Answered", "\\Deleted"]);

const imapUidsSchema = z.array(z.number().int().positive()).min(1).max(MAX_IMAP_FETCH_UIDS);

const imapMailboxSchema = z.string().min(1).max(255);

/**
 * Inner IMAP operation union — the client authors structured criteria only;
 * a raw IMAP query string is never accepted (command/args-are-data
 * convention, mirrors the process/git/ssh contexts).
 */
const imapOperationSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("search"),
    unseen: z.boolean().optional(),
    since: z.iso.date().optional(),
    from: z.string().min(1).max(320).optional(),
    subject: z.string().min(1).max(998).optional(),
    text: z.string().min(1).max(1024).optional(),
  }),
  z.strictObject({
    kind: z.literal("fetch"),
    uids: imapUidsSchema,
    parts: z.enum(["envelope", "headers", "text", "full"]),
  }),
  z.strictObject({
    kind: z.literal("store"),
    uids: imapUidsSchema,
    add_flags: z.array(imapFlagSchema).optional(),
    remove_flags: z.array(imapFlagSchema).optional(),
  }),
  z.strictObject({
    kind: z.literal("move"),
    uids: imapUidsSchema,
    target_mailbox: imapMailboxSchema,
  }),
  z.strictObject({
    kind: z.literal("copy"),
    uids: imapUidsSchema,
    target_mailbox: imapMailboxSchema,
  }),
  z.strictObject({
    kind: z.literal("expunge"),
  }),
]);

/**
 * IMAP action — request-mediated injection, implicit TLS only. Same
 * auth ladder as SMTP (PLAIN/LOGIN; XOAUTH2 for OAuth-type handles).
 * `imap_read_only` (policy field) refuses the mutating operation kinds
 * before this schema is even consulted by the injector.
 */
export const imapActionSchema = z.strictObject({
  type: z.literal(ActionType.IMAP),
  host: hostPattern,
  port: z.number().int().positive().max(65_535).optional(),
  mailbox: imapMailboxSchema.optional().default(DEFAULT_IMAP_MAILBOX),
  // XOAUTH2 identity: the mailbox account the access token is bound to.
  // Required by the engine for an OAuth-type secret (SMTP reads the same
  // identity off `from`; IMAP has no envelope, so it is its own field) and
  // refused for the username:password arm, whose username lives in the value.
  account: emailAddressSchema.optional(),
  operation: imapOperationSchema,
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

export type ImapAction = z.infer<typeof imapActionSchema>;

const websocketCollectSchema = z.strictObject({
  max_messages: z.number().int().positive().max(MAX_WS_COLLECT_MESSAGES).optional().default(1),
  window_ms: z
    .number()
    .int()
    .positive()
    .max(MAX_WS_COLLECT_WINDOW_MS)
    .optional()
    .default(DEFAULT_WS_COLLECT_WINDOW_MS),
});

/**
 * WebSocket URL: `wss://` anywhere, or `ws://` for loopback only — mirrors
 * core's `validateUrl` SSRF policy (same shape as `oauthEndpointUrlSchema`).
 */
const websocketUrlSchema = z.url().refine((value) => {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return (
    url.protocol === "wss:" || (url.protocol === "ws:" && LOOPBACK_URL_HOSTS.has(url.hostname))
  );
}, "WebSocket URL must use wss: (plain ws: is allowed for loopback only)");

/**
 * WebSocket action — request-mediated injection. The credential is applied
 * at the upgrade handshake via the same `injectionConfigSchema` HTTP reuses
 * (bearer/header/query/basic_auth). `message` absent = connect-and-listen
 * only; `collect` bounds how many frames are gathered before the vault
 * closes the connection and returns them.
 */
export const websocketActionSchema = z.strictObject({
  type: z.literal(ActionType.WEBSOCKET),
  url: websocketUrlSchema,
  injection: injectionConfigSchema,
  message: z.string().max(1_048_576).optional(),
  subprotocols: z.array(z.string().min(1).max(255)).max(16).optional(),
  collect: websocketCollectSchema.optional(),
  response_mode: responseModeSchema.optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

export type WebsocketAction = z.infer<typeof websocketActionSchema>;

/** Remote/local path: control characters and newlines refused at the boundary. */
const sftpPathSchema = z
  .string()
  .min(1)
  .max(4096)
  .refine((p) => !hasControlCharacters(p), {
    message: "Path must not contain control characters",
  });

/**
 * SFTP action shape — process-mediated injection over the same ephemeral
 * ssh-agent as the SSH context (`sshHostSchema`/`sshUserSchema`, declared
 * above with `sshActionSchema`). Bare (no cross-field refinement) for the
 * same `discriminatedUnion`-member reason `bareDatabaseActionSchema`
 * documents above; the two shapes — a transfer (`upload`, `download`, `list`)
 * on `host`, `user` and `remote_path`, and a `render` of the key's `entry` —
 * and the `local_path` requirement are `refineSftpAction`'s.
 */
const bareSftpActionSchema = z.strictObject({
  type: z.literal(ActionType.SFTP),
  host: sshHostSchema.optional(),
  user: sshUserSchema.optional(),
  port: z.number().int().min(1).max(65_535).optional(),
  operation: z.enum(["upload", "download", "list", "render"]),
  remote_path: sftpPathSchema.optional(),
  local_path: sftpPathSchema.optional(),
  entry: namePattern.optional(),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

type BareSftpAction = z.infer<typeof bareSftpActionSchema>;

/** The three transfers: `upload`, `download` and `list` on a named host, user and remote path. */
export type SftpAction = Omit<
  BareSftpAction,
  "host" | "user" | "remote_path" | "operation" | "entry"
> & {
  host: string;
  user: string;
  remote_path: string;
  operation: "upload" | "download" | "list";
  entry?: undefined;
};

/** The `sftp` action with `operation: "render"`: the key's render entry by name, its target the entry's. */
export type SftpRenderAction = Omit<
  BareSftpAction,
  "host" | "user" | "port" | "remote_path" | "local_path" | "operation" | "entry"
> & {
  operation: "render";
  entry: string;
  host?: undefined;
  user?: undefined;
  port?: undefined;
  remote_path?: undefined;
  local_path?: undefined;
};

const SFTP_TRANSFER_ONLY_KEYS = ["host", "user", "port", "remote_path", "local_path"] as const;
const SFTP_RENDER_ONLY_KEYS = ["entry"] as const;
const SFTP_TRANSFER_REQUIRED_KEYS = ["host", "user", "remote_path"] as const;

/**
 * The two shapes of the one `sftp` member, with the issues their two strict
 * objects would raise: a key of the other shape is unrecognized, a shape's
 * required key (`entry`; `host`, `user`, `remote_path`) is missing. Then, for
 * a transfer, `local_path` is required for `upload`/`download` (the
 * vault-local file side of the transfer) and refused for `list` (nothing
 * local to name).
 */
function refineSftpAction(data: BareSftpAction, ctx: z.RefinementCtx): void {
  const render = data.operation === "render";
  const stray = (render ? SFTP_TRANSFER_ONLY_KEYS : SFTP_RENDER_ONLY_KEYS).filter(
    (key) => data[key] !== undefined,
  );
  if (stray.length > 0) {
    ctx.addIssue({ code: "unrecognized_keys", keys: [...stray], path: [], input: data });
  }
  for (const key of render ? SFTP_RENDER_ONLY_KEYS : SFTP_TRANSFER_REQUIRED_KEYS) {
    if (data[key] === undefined) {
      ctx.addIssue({ code: "invalid_type", expected: "string", input: undefined, path: [key] });
    }
  }
  if (render) return;
  if ((data.operation === "upload" || data.operation === "download") && !data.local_path) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "local_path is required for upload/download",
      path: ["local_path"],
    });
  }
  if (data.operation === "list" && data.local_path !== undefined) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "local_path is not allowed for list",
      path: ["local_path"],
    });
  }
}

function isSftpActionShape(
  data: BareSftpAction,
): data is BareSftpAction & (SftpAction | SftpRenderAction) {
  return data.operation === "render"
    ? data.entry !== undefined && SFTP_TRANSFER_ONLY_KEYS.every((key) => data[key] === undefined)
    : data.entry === undefined &&
        SFTP_TRANSFER_REQUIRED_KEYS.every((key) => data[key] !== undefined);
}

export const sftpActionSchema = bareSftpActionSchema
  .superRefine(refineSftpAction)
  .refine(isSftpActionShape, NARROW_ONLY);

/**
 * Docker image reference: `[registry-host[:port]/]repo[:tag][@digest]`. The
 * registry component (when present) is the allowlist subject.
 */
const DOCKER_IMAGE_REGEX =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::\d{1,5})?\/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*(?::\w[\w.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$/;

const dockerImageSchema = z
  .string()
  .min(1)
  .max(512)
  .regex(DOCKER_IMAGE_REGEX, "Invalid image reference");

/**
 * Docker registry action — process-mediated injection: the vault spawns the
 * `docker` CLI. `timeout_ms`'s cap is raised for this context only (image
 * transfers routinely exceed the 5-minute norm). `network_isolation`/
 * `fs_isolation` on the secret refuse this context outright (before any
 * spawn) — the daemon, not the spawned CLI, performs the actual registry
 * I/O, so wrapping the CLI would isolate the messenger, not the actor.
 */
export const dockerRegistryActionSchema = z.strictObject({
  type: z.literal(ActionType.DOCKER_REGISTRY),
  operation: z.enum(["pull", "push"]),
  image: dockerImageSchema,
  timeout_ms: z
    .number()
    .int()
    .positive()
    .max(MAX_DOCKER_TIMEOUT_MS)
    .optional()
    .default(DEFAULT_DOCKER_TIMEOUT_MS),
});

export type DockerRegistryAction = z.infer<typeof dockerRegistryActionSchema>;

/**
 * Discriminated union over the execution context. Members are the BARE
 * `z.strictObject` schemas (under zod 3 a `superRefine`-wrapped member was a
 * `ZodEffects` without `.shape` and threw at construction; zod 4 returns the
 * object itself, and the members stay bare so each rule is defined once);
 * the four members with a cross-field rule (database/smtp/sftp/ssh) get it
 * applied here, in one outer `.superRefine` dispatching by `type`, calling
 * the exact same refine function their standalone exports use — defined
 * once, enforced both ways.
 *
 * Every member is a `z.strictObject`: an unknown key
 * inside an action is refused on REST (400), the CLI and MCP (`-32602`)
 * alike; the `headers`, `arguments` and mongodb `command` records stay open
 * by construction.
 *
 * `discriminatedUnion` (not a plain `z.union`) matters beyond dispatch speed:
 * it keeps field-level errors (a missing/invalid required field on any
 * variant) at the top level of `error.issues`. REST
 * (`routes/secrets.ts`) and CLI (`commands/secret/use.ts`) both read
 * `error.issues` directly, never the per-branch `invalid_union` errors —
 * under a plain `z.union` those field errors get buried per-branch and both
 * surfaces fall back to a bare "Invalid input" instead of naming the field.
 */
const useSecretActionUnion = z.discriminatedUnion("type", [
  httpActionSchema,
  processActionSchema,
  mcpActionSchema,
  bareDatabaseActionSchema,
  gitActionSchema,
  bareSshActionSchema,
  bareSmtpActionSchema,
  imapActionSchema,
  websocketActionSchema,
  bareSftpActionSchema,
  dockerRegistryActionSchema,
]);

type LooseUseSecretAction = z.output<typeof useSecretActionUnion>;

function isUseSecretActionShape(
  data: LooseUseSecretAction,
): data is
  | Exclude<LooseUseSecretAction, { type: "ssh" } | { type: "sftp" }>
  | (BareSshAction & (SshAction | SshBootstrapAction))
  | (BareSftpAction & (SftpAction | SftpRenderAction)) {
  switch (data.type) {
    case "ssh":
      return isSshActionShape(data);
    case "sftp":
      return isSftpActionShape(data);
    default:
      return true;
  }
}

export const useSecretActionSchema = useSecretActionUnion
  .superRefine((data, ctx) => {
    switch (data.type) {
      case "smtp":
        return refineSmtpAction(data, ctx);
      case "database":
        return refineDatabaseAction(data, ctx);
      case "sftp":
        return refineSftpAction(data, ctx);
      case "ssh":
        return refineSshAction(data, ctx);
    }
  })
  .refine(isUseSecretActionShape, NARROW_ONLY);

/** Discriminated union of context-specific use_secret action specifications. */
export type UseSecretAction = z.infer<typeof useSecretActionSchema>;

export const useSecretRequestSchema = z.strictObject({
  handle: handleSchema,
  action: useSecretActionSchema,
});

/** Request to use a secret via a context-specific action. */
export type UseSecretRequest = z.infer<typeof useSecretRequestSchema>;

/**
 * REST `POST /secrets/:handle/use` body: the handle rides the path, so the
 * body is the action alone — and nothing else.
 */
export const useSecretBodySchema = z.strictObject({ action: useSecretActionSchema });

const urlAllowlistSchema = z.array(z.string().min(1).max(2048)).max(100);
const commandAllowlistSchema = z.array(z.string().min(1).max(4096)).max(100);
const envAllowlistSchema = z
  .array(
    z.string().regex(/^(?!__proto__$)[A-Za-z_][A-Za-z0-9_]*$/, "Invalid environment variable name"),
  )
  .max(100);
const hostAllowlistSchema = z.array(z.string().min(1).max(2048)).max(100);
const HEADER_NAME_CHAR = "[a-zA-Z0-9\\-_]";
const responseHeaderAllowlistSchema = z
  .array(
    z
      .string()
      .min(1)
      .max(256)
      .regex(new RegExp(`^(?!__proto__$)${HEADER_NAME_CHAR}+$`), "Invalid header name characters"),
  )
  .max(100);

/**
 * The response headers a policy keeps from the egress proxy's answers: a header
 * name of `response_header_allowlist`'s characters, or a name's beginning
 * followed by one `*`; stored in lower case.
 */
export const keptResponseHeadersSchema = z
  .array(
    z
      .string()
      .regex(
        new RegExp(`^${HEADER_NAME_CHAR}{1,256}\\*?$`),
        "Invalid kept response header: a header name, or a name's beginning followed by one *",
      )
      .toLowerCase(),
  )
  .max(MAX_KEPT_RESPONSE_HEADER_ENTRIES);

/** What a path segment holds before `harpoc:<name>` where the egress proxy may write the secret into the path; `null` where it may not. */
export const proxyPathPrefixSchema = z
  .string()
  .max(MAX_PROXY_PATH_PREFIX_CHARS)
  .regex(/^[A-Za-z0-9._~-]*$/, "Invalid proxy path prefix characters")
  .nullable();

const smtpRecipientAllowlistSchema = z.array(recipientPatternSchema).max(100);
const localDirsSchema = z
  .array(
    z
      .string()
      .min(1)
      .max(4096)
      .regex(/^(?:\/(?![\\/])|[A-Za-z]:[\\/])/, "Invalid local directory: not an absolute path")
      .regex(/^\P{Cc}*$/u, "Invalid local directory: control character"),
  )
  .max(100);

const NUMERIC_LAST_LABEL = /(?:^|\.)(?:[0-9]+|0[xX][0-9a-fA-F]*)\.?$/;
const PLAIN_DOTTED_QUAD =
  /^(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$/;

/**
 * A host the address parser reads as IPv4 only in its plain dotted form:
 * a name whose last label is a decimal or `0x` number is one (the WHATWG URL parser's
 * "ends in a number" test, which `inet_aton`'s forms all meet), and it must be four
 * decimal numbers 0-255 without leading zeros.
 */
function isPlainSshHost(host: string): boolean {
  return !NUMERIC_LAST_LABEL.test(host) || PLAIN_DOTTED_QUAD.test(host);
}

export const MAX_SSH_BOOTSTRAP_KEYS = 16;

const sshBootstrapHostSchema = sshHostSchema.refine(isPlainSshHost, {
  message: "Invalid host: an IPv4 address only as four decimal numbers 0-255 without leading zeros",
});
const sshBootstrapPortSchema = z.number().int().min(1).max(65_535);
const sshBootstrapHostKeysSchema = z.array(sshHostKeyLineSchema).min(1).max(MAX_SSH_BOOTSTRAP_KEYS);
const sshBootstrapInstallKeysSchema = z
  .array(sshInstallKeyLineSchema)
  .min(1)
  .max(MAX_SSH_BOOTSTRAP_KEYS);

/**
 * The ssh bootstrap block as stored: the one host, port and user the
 * stored password may be sent to, the host's public keys (no trust on first use), the
 * public keys a bootstrap may install, and the opt-in to the sudoers rule.
 */
export const sshBootstrapPolicySchema = z.strictObject({
  host: sshBootstrapHostSchema,
  port: sshBootstrapPortSchema,
  user: sshUserSchema,
  host_keys: sshBootstrapHostKeysSchema,
  install_keys: sshBootstrapInstallKeysSchema,
  sudoers: z.boolean(),
});

/** The block as an administrator supplies it: the port defaults to 22, the opt-in to `false`. */
export const sshBootstrapPolicyInputSchema = z.strictObject({
  host: sshBootstrapHostSchema,
  port: sshBootstrapPortSchema.optional().default(22),
  user: sshUserSchema,
  host_keys: sshBootstrapHostKeysSchema,
  install_keys: sshBootstrapInstallKeysSchema,
  sudoers: z.boolean().optional().default(false),
});

export type SshBootstrapPolicy = z.output<typeof sshBootstrapPolicySchema>;
export type SshBootstrapPolicyInput = z.input<typeof sshBootstrapPolicyInputSchema>;

const renderHostSchema = sshBootstrapHostSchema.refine((host) => !isLoopbackSshHost(host), {
  message:
    "Invalid host: the vault host's own loopback (localhost, 127.0.0.0/8, 0.0.0.0) is no render target",
});
const renderPortSchema = z.number().int().min(1).max(65_535);
const renderPathSchema = z.string().refine(isNormalRemotePath, {
  message:
    "Invalid path: an absolute remote path of at most 4096 bytes without a control or format character, a line or paragraph separator, an empty, '.' or '..' segment or a trailing '/', its last segment at most 200 bytes and not of the render's temporary name form",
});
const renderHostKeysSchema = z.array(sshHostKeyLineSchema).min(1).max(MAX_RENDER_HOST_KEYS);

/** Why a render template is refused, the first that applies; `undefined` for one the schema admits. */
function renderTemplateRefusal(
  template: string,
  grammar: RenderTemplateGrammar,
): string | undefined {
  const bytes = utf8ByteLength(template);
  if (bytes === null) return "not UTF-8 text";
  if (bytes > MAX_RENDER_TEMPLATE_BYTES) {
    return `longer than ${String(MAX_RENDER_TEMPLATE_BYTES)} bytes`;
  }
  if (template.includes("\u0000")) return "a NUL character";
  if (parseRenderTemplate(template, grammar) === null) {
    return `every {{ must open a slot {{secret://name}} or {{secret://project/name}}, at most ${String(MAX_RENDER_SLOT_OCCURRENCES)} slots`;
  }
  return undefined;
}

function renderTemplateSchema(grammar: RenderTemplateGrammar) {
  return z.string().superRefine((template, ctx) => {
    const refusal = renderTemplateRefusal(template, grammar);
    if (refusal !== undefined) {
      ctx.addIssue({ code: "custom", message: `Invalid template: ${refusal}` });
    }
  });
}

const storedRenderTemplateSchema = renderTemplateSchema("stored");
const takenInRenderTemplateSchema = renderTemplateSchema("taken-in");

/**
 * A render entry as stored: the one host, port, user and
 * remote path a key secret may write a file to, the host's public keys, and
 * the template of the file's content.
 */
export const renderEntrySchema = z.strictObject({
  name: namePattern,
  host: renderHostSchema,
  port: renderPortSchema,
  user: sshUserSchema,
  path: renderPathSchema,
  host_keys: renderHostKeysSchema,
  template: storedRenderTemplateSchema,
});

/** The entry as an administrator supplies it: the port defaults to 22. */
export const renderEntryInputSchema = z.strictObject({
  name: namePattern,
  host: renderHostSchema,
  port: renderPortSchema.optional().default(22),
  user: sshUserSchema,
  path: renderPathSchema,
  host_keys: renderHostKeysSchema,
  template: takenInRenderTemplateSchema,
});

/** A slot secret's approval of a key's entry: the key's id, the entry's name and the entry's digest as approved. */
export const renderApprovalSchema = z.strictObject({
  key: z.string().min(1).max(64),
  entry: namePattern,
  digest: z.string().regex(/^[0-9a-f]{64}$/, "Invalid digest: 64 lowercase hex characters"),
});

/** One entry per name, one approval per key and entry. */
function refineRenderPolicy(
  policy: {
    entries: ReadonlyArray<{ name: string }>;
    approvals: ReadonlyArray<{ key: string; entry: string }>;
  },
  ctx: z.RefinementCtx,
): void {
  const names = new Set<string>();
  policy.entries.forEach((entry, i) => {
    if (names.has(entry.name)) {
      ctx.addIssue({
        code: "custom",
        message: "Duplicate entry name",
        path: ["entries", i, "name"],
      });
    }
    names.add(entry.name);
  });
  const pairs = new Set<string>();
  policy.approvals.forEach((approval, i) => {
    const pair = JSON.stringify([approval.key, approval.entry]);
    if (pairs.has(pair)) {
      ctx.addIssue({
        code: "custom",
        message: "Duplicate approval: one per key and entry",
        path: ["approvals", i],
      });
    }
    pairs.add(pair);
  });
}

export const renderPolicySchema = z
  .strictObject({
    entries: z.array(renderEntrySchema).max(MAX_RENDER_ENTRIES),
    approvals: z.array(renderApprovalSchema).max(MAX_RENDER_APPROVALS),
  })
  .superRefine(refineRenderPolicy);

export const renderPolicyInputSchema = z
  .strictObject({
    entries: z.array(renderEntryInputSchema).max(MAX_RENDER_ENTRIES),
    approvals: z.array(renderApprovalSchema).max(MAX_RENDER_APPROVALS),
  })
  .superRefine(refineRenderPolicy);

export type RenderEntry = z.output<typeof renderEntrySchema>;
export type RenderEntryInput = z.input<typeof renderEntryInputSchema>;
export type RenderApproval = z.output<typeof renderApprovalSchema>;
export type RenderPolicy = z.output<typeof renderPolicySchema>;
export type RenderPolicyInput = z.input<typeof renderPolicyInputSchema>;

/**
 * Per-secret injection policy as stored and loaded: every field present, no
 * defaults, no unknown keys. The vault always writes all nineteen fields, so a
 * decrypted blob that fails this schema is corruption, not a policy
 * from before a field existed — no such vault opens under v1.5. The nine
 * exceptions are read-side and live in core: the post-baseline fields
 * `strict_tree_exit`, `proxy` and `ssh_agent_socket` are defaulted to
 * `false`, `local_dirs` (read from `sftp_local_dirs` where only that key is
 * stored) to `[]`, `ssh_bootstrap` to `null`, `render` to
 * `{ entries: [], approvals: [] }`, `kept_response_headers` to `[]`,
 * `proxy_path_prefix` to `null` and `pq_key_exchange` to `false` by
 * `loadInjectionPolicy` before this parse, because blobs written by the
 * prepared v1.5.0 tree carry the baseline ten, blobs written before
 * deployment model B's egress proxy carry eleven, blobs written before its
 * agent socket carry twelve, blobs written before the local directories
 * carry thirteen, blobs written before the bootstrap block carry fourteen,
 * blobs written before the render field carry fifteen, blobs written
 * before the kept response headers and the path prefix carry sixteen, and
 * blobs written before the post-quantum requirement carry eighteen.
 */
export const injectionPolicySchema = z.strictObject({
  url_allowlist: urlAllowlistSchema,
  command_allowlist: commandAllowlistSchema,
  env_allowlist: envAllowlistSchema,
  host_allowlist: hostAllowlistSchema,
  response_mode: responseModeSchema,
  response_header_allowlist: responseHeaderAllowlistSchema,
  network_isolation: z.boolean(),
  fs_isolation: z.boolean(),
  smtp_recipient_allowlist: smtpRecipientAllowlistSchema,
  imap_read_only: z.boolean(),
  strict_tree_exit: z.boolean(),
  proxy: z.boolean(),
  ssh_agent_socket: z.boolean(),
  local_dirs: localDirsSchema,
  ssh_bootstrap: sshBootstrapPolicySchema.nullable(),
  render: renderPolicySchema,
  kept_response_headers: keptResponseHeadersSchema,
  proxy_path_prefix: proxyPathPrefixSchema,
  pq_key_exchange: z.boolean(),
});

/** Per-secret injection policy input (URL + host + command + env allowlists + HTTP response mode); every field defaults, an unknown key is refused. */
export const injectionPolicyInputSchema = z.strictObject({
  url_allowlist: urlAllowlistSchema.optional().default([]),
  command_allowlist: commandAllowlistSchema.optional().default([]),
  env_allowlist: envAllowlistSchema.optional().default([]),
  host_allowlist: hostAllowlistSchema.optional().default([]),
  response_mode: responseModeSchema.optional().default(ResponseMode.FILTERED),
  response_header_allowlist: responseHeaderAllowlistSchema.optional().default([]),
  network_isolation: z.boolean().optional().default(false),
  fs_isolation: z.boolean().optional().default(false),
  smtp_recipient_allowlist: smtpRecipientAllowlistSchema.optional().default([]),
  imap_read_only: z.boolean().optional().default(false),
  strict_tree_exit: z.boolean().optional().default(false),
  proxy: z.boolean().optional().default(false),
  ssh_agent_socket: z.boolean().optional().default(false),
  local_dirs: localDirsSchema.optional().default([]),
  ssh_bootstrap: sshBootstrapPolicyInputSchema.nullable().optional().default(null),
  render: renderPolicyInputSchema.optional().default(() => ({ entries: [], approvals: [] })),
  kept_response_headers: keptResponseHeadersSchema.optional().default([]),
  proxy_path_prefix: proxyPathPrefixSchema.optional().default(null),
  pq_key_exchange: z.boolean().optional().default(false),
});

/**
 * Per-secret injection policy: allowlists constraining where a credential may
 * be used (thesis §4.7 target allowlisting). `url_allowlist` bounds URL targets
 * (HTTP, Git-over-HTTPS, MCP-over-HTTP); `host_allowlist` bounds host and
 * host:port targets (SSH, Git-over-SSH, database); `command_allowlist` bounds
 * process-mediated binaries; `env_allowlist` names additional environment
 * variables passed through to a spawned subprocess. `response_mode` is the
 * HTTP response shaping floor (default `filtered`; per-invocation overrides
 * may only tighten it, thesis §4.5.2); `response_header_allowlist` names the
 * headers still returned under `status_only`. `network_isolation` (thesis
 * §4.5.3 layer 4, default `false`) demands that every child process spawned
 * with this secret runs without network access — fail-closed: platforms that
 * cannot deliver it refuse the use. `fs_isolation` (default `false`) demands
 * write-deny filesystem isolation for every process-mediated child and every
 * stdio MCP downstream: Linux via setpriv with Landlock support or, behind it,
 * bubblewrap's read-only root bind, macOS via sandbox-exec, Windows refused
 * fail-closed (unsupported by design); writes to `/dev/null` are exempt on
 * every mechanism.
 * `smtp_recipient_allowlist` (v1.3, default `[]`) bounds SMTP recipients
 * (exact addresses or `*@domain` patterns): absent, any
 * recipient is allowed for a body-only send; configured, every recipient
 * (to/cc/bcc) must match, and an attachment-bearing send additionally
 * refuses outright unless the list is configured — that coupling rule is
 * enforced by the SMTP injector, not this schema. `imap_read_only` (v1.3,
 * default `false`) is a tighten-only knob (same shape as `response_mode`):
 * set, it refuses the mutating IMAP operation kinds (`store`/`move`/`copy`/
 * `expunge`) before any socket opens.
 * `strict_tree_exit` (default `false`) is a tighten-only knob for
 * the process-mediated contexts and the stdio MCP downstream: nothing the
 * child started outlives the call. Windows runs the child inside the vault's
 * kill-on-close job wrapper in strict mode, so a normal exit closes the job
 * on the whole tree, and a host without the wrapper refuses the use
 * fail-closed (`STRICT_TREE_EXIT_UNAVAILABLE`); POSIX kills the child's
 * process group after its own exit (a descendant that called `setsid`
 * escapes, and so does what an acknowledged `sudo`, `doas` or `su` runs
 * under another account, as on the timeout path). Request-mediated actions
 * spawn no child and are unaffected.
 * `proxy` (deployment model B, default `false`) is the secret's
 * opt-in to the egress credential proxy (`harpoc server start --proxy`):
 * set, a placeholder naming this secret in a request through the proxy is
 * swapped for the value when the target lies inside `url_allowlist`; unset,
 * the proxy refuses the placeholder (`PROXY_PLACEHOLDER_DENIED`).
 * `response_mode` and `response_header_allowlist` do not reach a proxied
 * response, which streams to the agent's client under the proxy's
 * best-effort exact-value redaction.
 * `ssh_agent_socket` (deployment model B, default `false`) is the
 * secret's opt-in to the consumer ssh-agent sockets (`harpoc server start
 * --ssh-agent`): set, a consumer holding the `use` grant is served the key's
 * public half and may have it sign a user authentication request for a
 * session bound to a host whose pinned `ssh.known_hosts` key it presented and
 * which `host_allowlist` admits; unset, the socket neither lists nor signs
 * with the key.
 * `local_dirs` (default `[]`) lists the directories the
 * local file of an sftp `upload` or `download` and of an smtp attachment must
 * resolve inside (absolute POSIX or drive paths, at most 100): an empty list
 * refuses both operations and every attachment, and a path inside the vault
 * directory (in a daemon also a path it declares) is refused whatever is
 * listed — the resolution and the refusals are the judgement of
 * `core/src/injection/local-path.ts`, not this schema's.
 * `ssh_bootstrap` (default `null`) is the secret's ssh bootstrap block:
 * absent, every `ssh` `bootstrap` is refused; present, the secret
 * serves the bootstrap alone, to the one host, port and user it names,
 * verified against `host_keys` and installing one of `install_keys`, and
 * `sudoers` allows the passwordless rule. Beside `proxy` or
 * `ssh_agent_socket`, or on a secret that is not an `api_key`, it is refused
 * by the engine (`INVALID_INPUT`, a failed `policy.grant` row), not by this
 * schema.
 * `render` (default `{ entries: [], approvals: [] }`) is the
 * secret's part in an sftp render: on a key secret,
 * `entries` (at most 16, one per name) each name the host, port, user and
 * remote path a file may be written to with the key, the host's public keys
 * and the file's template; on a slot's secret, `approvals` (at most 32, one
 * per key and entry) each name a key secret's id, the entry and the SHA-256
 * of the entry as approved. The rules across fields and secrets — entries
 * beside approvals or beside another field, an entry's host outside
 * `host_allowlist` — are the engine's, not this schema's.
 * `kept_response_headers` (default `[]`) names the response headers the
 * egress proxy keeps from a brokered answer (`keptResponseHeadersSchema`);
 * an entry that can name only a header never kept is refused by the engine
 * (`INVALID_INPUT`, a failed `policy.grant` row), not by this schema.
 * `proxy_path_prefix` (default `null`) is the secret's opt-in to a path
 * position in the egress proxy: what a path segment holds before
 * `harpoc:<name>` (`proxyPathPrefixSchema`); `null` opts out.
 * `pq_key_exchange` (default `false`) is a tighten-only knob: set, every
 * connection the vault itself opens to a target for this secret needs a
 * post-quantum (hybrid) key exchange, and a use that cannot have one is
 * refused (`PQ_KEY_EXCHANGE_REQUIRED`). It governs no connection a consumer
 * opens: beside `ssh_agent_socket`, where the consumer's own `ssh` picks the
 * exchange, it is refused by the engine (`INVALID_INPUT`, a failed
 * `policy.grant` row), not by this schema.
 * The shape the vault stores, loads and returns: every field
 * present, no defaults — defaults apply at `injectionPolicyInputSchema`, never
 * on the stored blob.
 */
export type InjectionPolicy = z.output<typeof injectionPolicySchema>;

/**
 * The policy as callers may supply it: every field optional; the vault (or
 * the schema's defaults) fills in empty allowlists and `filtered` mode.
 */
export type InjectionPolicyInput = z.input<typeof injectionPolicyInputSchema>;

/**
 * PUT injection-policy request body (wire shape): the stored policy shape —
 * every field required, no defaults, unknown keys refused — plus the
 * per-operation interpreter acknowledgement flag (thesis §4.5.3), which is a
 * request field, never stored on the policy. Built by `.extend()` on the
 * strict `injectionPolicySchema`, so the wire and the stored shape cannot
 * drift; the strictness is inherited and pinned by test.
 * An omitting client is told which field it dropped instead of
 * having an isolation flag or a mail guard silently reset.
 */
export const setInjectionPolicyRequestSchema = injectionPolicySchema.extend({
  acknowledge_interpreters: z.boolean().optional().default(false),
});

/** The PUT injection-policy body as a client must send it. */
export type SetInjectionPolicyRequest = z.input<typeof setInjectionPolicyRequestSchema>;

/**
 * Database endpoint-authentication config. TLS is required by default; `disable`
 * is the audited per-secret opt-out (thesis §4.5.5): the connection is not
 * encrypted and no certificate proves the server, on whatever network it runs.
 */
export const databaseConnectionConfigSchema = z.strictObject({
  tls_mode: z.enum(["require", "disable"]).optional(),
  ca_pem: z.string().min(1).max(65_536).optional(),
  servername: z
    .string()
    .min(1)
    .max(255)
    .regex(/^[a-zA-Z0-9._-]+$/, "Invalid servername")
    .optional(),
});

export type DatabaseConnectionConfig = z.infer<typeof databaseConnectionConfigSchema>;

/** SSH endpoint-authentication config: host keys pinned at secret creation. */
export const sshConnectionConfigSchema = z.strictObject({
  known_hosts: z.array(z.string().min(1).max(4096)).min(1).max(50),
});

export type SshConnectionConfig = z.infer<typeof sshConnectionConfigSchema>;

/**
 * Mail (SMTP/IMAP) endpoint-authentication config — the database group's TLS
 * policy in the mail contexts' idiom, shaped 1:1 onto core's
 * `MailTlsConfig`. `tls` absent means TLS against the default system CAs;
 * `{ ca }` pins a private CA bundle; `false` is the audited plaintext opt-out
 * — honored by the **implicit-TLS SMTP leg only** (`tls_opt_out: true` lands
 * in the `secret.use` row). A `starttls` smtp action upgrades before
 * authenticating and IMAP is implicit-TLS-only, so both refuse
 * at use time on a secret carrying `tls: false` rather than silently ignoring
 * an opt-out the admin believes is in force.
 */
export const mailConnectionConfigSchema = z.strictObject({
  tls: z
    .union([z.literal(false), z.strictObject({ ca: z.string().min(1).max(65_536).optional() })])
    .optional(),
});

export type MailConnectionConfig = z.infer<typeof mailConnectionConfigSchema>;

/**
 * Git-HTTPS endpoint-authentication config: a private CA the vault pins for
 * the HTTPS transport through vault-authored `-c http.sslCAInfo` (both curl
 * backends — `http.schannelUseSSLCAInfo` covers Windows, where the vault
 * also names the schannel backend: `WIN32_PINNED_CA_CONFIG` in core's git
 * injector). Git-over-SSH uses the `ssh` group's host keys instead.
 */
export const gitConnectionConfigSchema = z.strictObject({
  ca_pem: z.string().min(1).max(65_536),
});

export type GitConnectionConfig = z.infer<typeof gitConnectionConfigSchema>;

/** The HTTP context's private-CA pin: the per-call dispatcher trusts this CA, and only this CA, for the request and its redirects — the default trust store is replaced for that dispatcher. */
export const httpConnectionConfigSchema = z.strictObject({
  ca_pem: z.string().min(1).max(65_536),
});

export type HttpConnectionConfig = z.infer<typeof httpConnectionConfigSchema>;

/**
 * Per-secret endpoint-authentication pins (KEK-encrypted at rest), the §4.7
 * "authenticated target connections" counterpart to the target allowlist. Set
 * only via the trusted admin path (CLI/REST) — never via an MCP tool. `ssh` is
 * shared by the SSH and Git-over-SSH contexts, `mail` by the SMTP and IMAP
 * contexts (v1.3). At least one of `database` / `ssh` / `mail` / `git` / `http` must be
 * present; `git` pins a private CA for the Git-HTTPS transport, `http` one for the HTTP
 * context.
 */
export const connectionConfigSchema = z
  .strictObject({
    database: databaseConnectionConfigSchema.optional(),
    ssh: sshConnectionConfigSchema.optional(),
    mail: mailConnectionConfigSchema.optional(),
    git: gitConnectionConfigSchema.optional(),
    http: httpConnectionConfigSchema.optional(),
  })
  .superRefine((data, ctx) => {
    if (!data.database && !data.ssh && !data.mail && !data.git && !data.http) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "connection config must set at least one of database, ssh, mail, git or http",
        path: [],
      });
    }
  });

export type ConnectionConfig = z.infer<typeof connectionConfigSchema>;

const mcpTransportValues = Object.values(McpTransport) as [McpTransport, ...McpTransport[]];
export const mcpTransportSchema = z.enum(mcpTransportValues);

const mcpProtocolRevisionValues = Object.values(McpProtocolRevision) as [
  McpProtocolRevision,
  ...McpProtocolRevision[],
];
export const mcpProtocolRevisionSchema = z.enum(mcpProtocolRevisionValues);

/**
 * Per-secret downstream MCP server configuration (trusted admin path only).
 * stdio requires `command` + `env_var`; http requires `url`.
 */
export const mcpServerConfigSchema = z
  .strictObject({
    server_name: z
      .string()
      .regex(/^[a-zA-Z0-9_-]+$/, "Invalid server name format")
      .max(MAX_NAME_LENGTH),
    transport: mcpTransportSchema,
    protocol: mcpProtocolRevisionSchema.optional().default(McpProtocolRevision.LEGACY),
    command: z.string().min(1).max(4096).optional(),
    args: z.array(z.string().max(4096)).max(MAX_PROCESS_ARGS).optional(),
    env_var: z
      .string()
      .regex(/^(?!__proto__$)[A-Za-z_][A-Za-z0-9_]*$/, "Invalid environment variable name")
      .optional(),
    working_directory: z.string().min(1).max(4096).optional(),
    url: httpishUrlSchema.optional(),
  })
  .superRefine((data, ctx) => {
    if (data.transport === McpTransport.STDIO) {
      if (!data.command) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "command is required for stdio transport",
          path: ["command"],
        });
      }
      if (!data.env_var) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "env_var is required for stdio transport",
          path: ["env_var"],
        });
      }
    }
    if (data.transport === McpTransport.HTTP && !data.url) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "url is required for http transport",
        path: ["url"],
      });
    }
  });

/**
 * Per-secret downstream MCP server configuration (KEK-encrypted at rest).
 * Set only via the trusted admin path (CLI/REST) — never via an MCP tool.
 * stdio: `command` + `env_var` required; the launch command is validated
 * against the secret's command allowlist (fail-safe deny) at every use.
 * http: `url` required; validated against the URL allowlist and SSRF checks.
 * `protocol` selects the MCP revision the vault speaks to it — `2025-11-25`
 * (the default; the plain initialize handshake) or `2026-07-28` (pinned; the
 * connect fails loudly if the server does not offer it). Never negotiated
 * automatically.
 */
export type McpServerConfig = z.infer<typeof mcpServerConfigSchema>;
export type McpServerConfigInput = z.input<typeof mcpServerConfigSchema>;

export const accessPolicyInputSchema = z
  .strictObject({
    principal_type: principalTypeSchema,
    principal_id: z.string().min(1),
    permissions: z.array(permissionSchema).min(1),
    expires_at: z.number().int().positive().max(MAX_DATE_MILLIS).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.principal_type === "agent" && !agentNameSchema.safeParse(data.principal_id).success) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "principal_id must be a valid agent name for an agent principal",
        path: ["principal_id"],
      });
    }
  });

/** Access-policy grant request body (principal + permissions). */
export type AccessPolicyInput = z.infer<typeof accessPolicyInputSchema>;

// ---------------------------------------------------------------------------
// Agent governance schemas (v1.4)
// ---------------------------------------------------------------------------

export const agentStatusFilterSchema = z.enum(["active", "inactive", "all"]);

export const issuedTokenStatusFilterSchema = z.enum(["active", "expired", "revoked", "all"]);

/** Register-agent request body. */
export const registerAgentInputSchema = z.strictObject({
  name: agentNameSchema,
  description: z.string().max(AGENT_DESCRIPTION_MAX_LENGTH).optional(),
  owner: z.string().max(AGENT_OWNER_MAX_LENGTH).optional(),
});

/** Update-agent request body: description/owner only — renaming an agent is not supported. */
export const updateAgentInputSchema = z.strictObject({
  description: z.string().max(AGENT_DESCRIPTION_MAX_LENGTH).optional(),
  owner: z.string().max(AGENT_OWNER_MAX_LENGTH).optional(),
});

/**
 * Set-agent-permissions request body: an empty `permissions` array is valid
 * (it clears the grant — a matrix cell with no permissions writes nothing);
 * `create` is never grantable per secret and is refused at the engine, not
 * here.
 */
export const setAgentPermissionsInputSchema = z.strictObject({
  permissions: z.array(permissionSchema),
  expires_at: z.number().int().positive().max(MAX_DATE_MILLIS).optional(),
});

export const listAgentsQuerySchema = z.object({
  status: agentStatusFilterSchema.optional(),
});

export const listTokensQuerySchema = z.object({
  status: issuedTokenStatusFilterSchema.optional(),
  agent: agentNameSchema.optional(),
});

export type RegisterAgentInput = z.infer<typeof registerAgentInputSchema>;
export type UpdateAgentInput = z.infer<typeof updateAgentInputSchema>;
export type SetAgentPermissionsInput = z.infer<typeof setAgentPermissionsInputSchema>;
export type AgentStatusFilter = z.infer<typeof agentStatusFilterSchema>;
export type IssuedTokenStatusFilter = z.infer<typeof issuedTokenStatusFilterSchema>;

export const auditQuerySchema = z.object({
  secret_id: z.uuid().optional(),
  event_type: auditEventTypeSchema.optional(),
  exclude_event_type: auditEventTypeSchema.optional(),
  since: z.number().int().nonnegative().optional(),
  until: z.number().int().nonnegative().optional(),
  success: z.boolean().optional(),
  limit: z.number().int().positive().max(1000).optional(),
  /** Filter by the audited principal's type (v1.4 agent-governance audit filters). */
  principal_type: principalTypeSchema.optional(),
  /** Filter by the audited principal's id; paired with `principal_type`. */
  principal_id: z.string().min(1).optional(),
});

export const healthResponseSchema = z.object({
  state: vaultStateSchema,
  version: z.string().min(1),
});

/** GET /health response (also the SDK VaultClient.getHealth result). */
export type HealthResponse = z.infer<typeof healthResponseSchema>;

// ---------------------------------------------------------------------------
// Session file schema (for deserializing session.json)
// ---------------------------------------------------------------------------

const base64Pattern = z.base64().min(1);

/** How the session file's `session_key` is protected at rest (thesis §4.6 off-host hardening). */
export const sessionKeyProtectionSchemeSchema = z.enum([
  "none",
  "dpapi",
  "keychain",
  "secret-service",
  "keyring",
]);

export type SessionKeyProtectionScheme = z.infer<typeof sessionKeyProtectionSchemeSchema>;

export const sessionFileSchema = z.object({
  version: z.literal(1),
  session_id: z.string().min(1),
  vault_id: z.string().min(1),
  created_at: z.number().int().positive(),
  expires_at: z.number().int().positive(),
  max_expires_at: z.number().int().positive(),
  /** Scheme wrapping `session_key`; required — every writer sets it. */
  key_protection: sessionKeyProtectionSchemeSchema,
  session_key: base64Pattern,
  wrapped_kek: base64Pattern,
  wrapped_kek_iv: base64Pattern,
  wrapped_kek_tag: base64Pattern,
  wrapped_jwt_key: base64Pattern,
  wrapped_jwt_key_iv: base64Pattern,
  wrapped_jwt_key_tag: base64Pattern,
  wrapped_audit_key: base64Pattern,
  wrapped_audit_key_iv: base64Pattern,
  wrapped_audit_key_tag: base64Pattern,
});

/** Session file persisted at ~/.harpoc/session.json (all binary values base64-encoded). */
export type SessionFile = z.infer<typeof sessionFileSchema>;

// ---------------------------------------------------------------------------
// Audit-chain anchor
// ---------------------------------------------------------------------------

export const AUDIT_CHAIN_ANCHOR_FORMAT = "harpoc-audit-anchor/1";

/**
 * Exportable audit-chain tail link. Comparing a stored anchor against the
 * live chain detects tail truncation and database rollback — attacks the
 * chain HMACs alone cannot see, since a shorter chain is still valid.
 * The anchor holds no sensitive material (`row_hmac` is stored in plaintext
 * in the database); its value comes entirely from being stored OFF-HOST.
 */
export const auditChainAnchorSchema = z.strictObject({
  format: z.literal(AUDIT_CHAIN_ANCHOR_FORMAT),
  vault_id: z.string().min(1),
  last_id: z.number().int().positive(),
  /** Informational — the row's chain HMAC already covers its timestamp; verification compares only `row_hmac`. */
  timestamp: z.number().int().positive(),
  row_hmac: z.string().regex(/^[0-9a-f]{64}$/, "must be 64 lowercase hex characters"),
});

export type AuditChainAnchor = z.infer<typeof auditChainAnchorSchema>;

// ---------------------------------------------------------------------------
// OAuth schemas (v1.1)
// ---------------------------------------------------------------------------

const oauthGrantTypeValues = Object.values(OAuthGrantType) as [OAuthGrantType, ...OAuthGrantType[]];
export const oauthGrantTypeSchema = z.enum(oauthGrantTypeValues);

const oauthProviderPresetValues = Object.values(OAuthProviderPreset) as [
  OAuthProviderPreset,
  ...OAuthProviderPreset[],
];
export const oauthProviderPresetSchema = z.enum(oauthProviderPresetValues);

// Mirrors core's validateUrl SSRF policy: HTTPS anywhere, plain HTTP for loopback only.
const oauthEndpointUrlSchema = z.url().refine((value) => {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return (
    url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_URL_HOSTS.has(url.hostname))
  );
}, "URL must use HTTPS (plain HTTP is allowed for loopback only)");

export const oauthProviderConfigSchema = z
  .object({
    provider: oauthProviderPresetSchema,
    grant_type: oauthGrantTypeSchema,
    token_endpoint: oauthEndpointUrlSchema,
    auth_endpoint: oauthEndpointUrlSchema.optional(),
    device_authorization_endpoint: oauthEndpointUrlSchema.optional(),
    client_id: z.string().min(1),
    client_secret: z.string().min(1).optional(),
    token_endpoint_auth_method: z.enum(["client_secret_post", "client_secret_basic"]).optional(),
    scopes: z.array(z.string().min(1)).optional(),
    redirect_uri: z.url().optional(),
    pkce_method: z.literal("S256").optional(),
    // Never stored with the rest: the secret's injection policy is the requirement's one home.
    pq_key_exchange: z.boolean().optional(),
  })
  .superRefine((data, ctx) => {
    if (data.grant_type === OAuthGrantType.AUTHORIZATION_CODE && !data.auth_endpoint) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "auth_endpoint is required for authorization_code grant type",
        path: ["auth_endpoint"],
      });
    }
    if (data.grant_type === OAuthGrantType.DEVICE_CODE && !data.device_authorization_endpoint) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "device_authorization_endpoint is required for device_code grant type",
        path: ["device_authorization_endpoint"],
      });
    }
  });

/** OAuth provider configuration (stored alongside secret). */
export type OAuthProviderConfig = z.infer<typeof oauthProviderConfigSchema>;

export const startOAuthFlowInputSchema = z.strictObject({
  name: namePattern,
  provider: oauthProviderPresetSchema,
  grant_type: oauthGrantTypeSchema,
  client_id: z.string().min(1),
  client_secret: z.string().min(1).optional(),
  token_endpoint_auth_method: z.enum(["client_secret_post", "client_secret_basic"]).optional(),
  scopes: z.array(z.string().min(1)).optional(),
  project: namePattern.optional(),
  auth_endpoint: oauthEndpointUrlSchema.optional(),
  token_endpoint: oauthEndpointUrlSchema.optional(),
  device_authorization_endpoint: oauthEndpointUrlSchema.optional(),
  pq_key_exchange: z.boolean().optional(),
});

export type StartOAuthFlowInput = z.infer<typeof startOAuthFlowInputSchema>;

// ---------------------------------------------------------------------------
// Certificate schemas (v1.1)
// ---------------------------------------------------------------------------

const beginsAsPem = (text: string): boolean => text.startsWith("-----BEGIN ");
const NOT_PEM = "Value must be PEM-encoded";
const pemPattern = z.string().min(1).refine(beginsAsPem, NOT_PEM);
/** Bounded in front in UTF-16 units: the engine and `CertManager` count the text's bytes, never fewer. */
const cappedPemPattern = z.string().min(1).max(MAX_PEM_TEXT_BYTES).refine(beginsAsPem, NOT_PEM);

export const certificateImportSchema = z.strictObject({
  name: namePattern,
  private_key_pem: cappedPemPattern,
  certificate_pem: cappedPemPattern,
  chain_pem: pemPattern.optional(),
  project: namePattern.optional(),
  auto_renew: z.boolean().optional().default(false),
  renew_before_days: z.number().int().positive().max(365).optional().default(30),
});

export type CertificateImportRequest = z.infer<typeof certificateImportSchema>;

/**
 * The *pre-parse* shape: `auto_renew` and `renew_before_days` carry schema
 * defaults, so the parsed type has them required while a caller may legitimately
 * omit them. Client-facing input types take this one; anything reading a parsed
 * request takes `CertificateImportRequest`.
 */
export type CertificateImportRequestInput = z.input<typeof certificateImportSchema>;

/** The attach step of a `cert csr` secret: the issued certificate (and its chain) for the key the vault holds — the two public-material fields of the import request, the key never crossing the wire. */
export const attachCertificateRequestSchema = z.strictObject({
  certificate_pem: cappedPemPattern,
  chain_pem: pemPattern.optional(),
});

export type AttachCertificateRequest = z.infer<typeof attachCertificateRequestSchema>;

export const generateCsrRequestSchema = z
  .strictObject({
    name: namePattern,
    subject: z.string().min(1),
    sans: z.array(z.string().min(1)).optional(),
    algorithm: z.enum(CERT_KEY_ALGORITHMS).optional(),
    bits: z.literal(CERT_RSA_BITS).optional(),
    curve: z.enum(CERT_EC_CURVES).optional(),
    parameter_set: z.literal(CERT_ML_DSA_SETS).optional(),
    project: namePattern.optional(),
  })
  .superRefine((data, ctx) => {
    const algorithm = data.algorithm ?? DEFAULT_CERT_KEY.algorithm;
    if (data.bits !== undefined && algorithm !== "rsa") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'bits applies only to algorithm "rsa"',
        path: ["bits"],
      });
    }
    if (data.curve !== undefined && algorithm !== "ec") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'curve applies only to algorithm "ec"',
        path: ["curve"],
      });
    }
    if (data.parameter_set !== undefined && algorithm !== "ml-dsa") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'parameter_set applies only to algorithm "ml-dsa"',
        path: ["parameter_set"],
      });
    }
  });
export type GenerateCsrRequest = z.infer<typeof generateCsrRequestSchema>;
