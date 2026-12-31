import { z } from "zod";
import {
  MAX_NAME_LENGTH,
  OAuthGrantType,
  SecretType,
  secretTypeSchema,
  startOAuthFlowInputSchema,
  useSecretActionSchema,
} from "@harpoc/shared";
import type { StartOAuthFlowInput } from "@harpoc/shared";

/**
 * The nine tools' advertised contract — name, description and input schema —
 * in one core-free module: the in-process server (`server.ts`) and the REST
 * bridge (`bridge.ts`) register from the same objects, so `tools/list` cannot
 * drift between them (pinned in `bridge.test.ts`).
 */
export const LIST_SECRETS_TOOL = {
  name: "list_secrets",
  config: {
    description: "List all secrets in the vault (metadata only, never values)",
    inputSchema: z.object({
      project: z.string().optional().describe("Filter by project name"),
      type: z
        .string()
        .optional()
        .describe("Filter by secret type (api_key, oauth_token, certificate)"),
      status: z
        .string()
        .optional()
        .describe("Filter by status (active, pending, expired, revoked)"),
    }),
  },
};

export const GET_SECRET_INFO_TOOL = {
  name: "get_secret_info",
  config: {
    description: "Get metadata for a specific secret (never returns the value)",
    inputSchema: z.object({
      handle: z
        .string()
        .describe("Secret handle (e.g. secret://my-api-key or secret://project/name)"),
    }),
  },
};

export const USE_SECRET_TOOL = {
  name: "use_secret",
  config: {
    description:
      "Use a secret via a context-specific action — an HTTP request, a process execution, a proxied MCP tool call, a database query or command (PostgreSQL, MySQL, Redis or MongoDB), a Git operation, an SSH command or the first login to a host by its stored password, an SMTP send, an IMAP mailbox operation, a WebSocket exchange, an SFTP transfer or a file written from other secrets' values, or a Docker registry pull/push. The secret value is injected at the execution layer and never exposed.",
    inputSchema: z.object({
      handle: z.string().describe("Secret handle (secret://name)"),
      action: useSecretActionSchema.describe(
        "Action specification. HTTP: {type:'http', method, url, injection, headers?, body?, follow_redirects?, response_mode?}. Process: {type:'process', command, args?, env_var, working_directory?}. MCP: {type:'mcp', server, tool, arguments?}. Database: {type:'database', engine:'postgresql'|'mysql', host, database, query, params?} for SQL, or {type:'database', engine:'redis'|'mongodb', host, database, command} for the key-value/document engines (SQL takes query, redis takes a string-array command, mongodb takes a document command). Git: {type:'git', operation:'clone'|'pull'|'push'|'fetch'|'ls-remote', repository, refspecs?, args?, working_directory?} (refspecs on a fetch only; a clone that a daemon serves needs working_directory; ls-remote returns the remote's refs). SSH: {type:'ssh', host, user, command, port?}, or {type:'ssh', operation:'bootstrap', host, user, public_key, port?, sudoers?} — the first login by the secret's stored password, which installs public_key ('<type> <base64>', no comment) and with sudoers a passwordless sudo rule; host, user, port, the key and sudoers must be what the secret's bootstrap block allows, and the result is a status and no output: {type:'ssh_bootstrap', key, sudoers}. SMTP: {type:'smtp', host, from, to, subject, text?|html?, cc?, bcc?, headers?, attachments?, security?, port?}. IMAP: {type:'imap', host, mailbox?, operation:{kind:'search'|'fetch'|'store'|'move'|'copy'|'expunge', ...}, port?}. WebSocket: {type:'websocket', url, injection, message?, subprotocols?, collect?, response_mode?}. SFTP: {type:'sftp', host, user, operation:'upload'|'download'|'list', remote_path, local_path?, port?}, or {type:'sftp', operation:'render', entry} — writes the file a render entry of the secret names, on the entry's host, from the administrator's template filled with the values of other secrets that approved the entry; the agent names the entry alone, and the result is a status and no output: {type:'sftp_render', status:'written'}. Docker registry: {type:'docker_registry', operation:'pull'|'push', image}. HTTP response_mode ('full'|'filtered'|'status_only') may only equal or tighten the secret's policy mode; 'status_only' returns the status code without a body. Target allowlists, local directories, render entries and their approvals, the response-mode policy, TLS/host-key pinning, recipient allowlists, read-only mode, strict tree exit and downstream config are set out-of-band via the trusted admin path (CLI/REST), never here.",
      ),
    }),
  },
};

export const CREATE_SECRET_TOOL = {
  name: "create_secret",
  config: {
    description:
      "Create a new secret. The value is collected out-of-band — via a one-time browser form (URL-mode elicitation) when the client supports it, otherwise set separately via CLI. Secret values never pass through the LLM.",
    inputSchema: z.object({
      name: z
        .string()
        .regex(/^[a-zA-Z0-9_-]+$/)
        .max(MAX_NAME_LENGTH)
        .describe("Secret name (alphanumeric, hyphens, underscores)"),
      type: secretTypeSchema.describe("Secret type"),
      project: z
        .string()
        .regex(/^[a-zA-Z0-9_-]+$/)
        .max(MAX_NAME_LENGTH)
        .optional()
        .describe("Project namespace"),
    }),
  },
};

/** A name or project for a hint: `--` quoted, so Windows PowerShell 5.1 keeps it. */
export function hintWord(value: string): string {
  return value === "--" ? '"--"' : value;
}

/** The pending answer, naming the vault-user command that sets this create's value. */
export function pendingHint(
  secretName: string,
  type: SecretType,
  project: string | undefined,
): string {
  const typeFlag = type === SecretType.API_KEY ? "" : ` --type ${type}`;
  const projectFlag = project === undefined ? "" : ` --project ${hintWord(project)}`;
  const command = secretName.startsWith("-")
    ? `harpoc secret set${typeFlag}${projectFlag} "--" ${hintWord(secretName)}`
    : `harpoc secret set ${secretName}${typeFlag}${projectFlag}`;
  return `Secret created. Set the value with: ${command}`;
}

const PLAIN_HINT_WORD = /^[A-Za-z0-9_][A-Za-z0-9._:@/+=-]*$/;

/** A hint's ` <flag> <value>`, the placeholder for a value that is not a plain word. */
function optionFlag(flag: string, value: string | undefined, placeholder: string): string {
  if (value === undefined) return "";
  return ` ${flag} ${PLAIN_HINT_WORD.test(value) ? value : placeholder}`;
}

/** The vault-user `harpoc oauth connect` command that completes a `start_oauth_flow` grant. */
export function oauthConnectCommand(
  flow: Pick<
    StartOAuthFlowInput,
    | "name"
    | "provider"
    | "grant_type"
    | "client_id"
    | "project"
    | "scopes"
    | "token_endpoint_auth_method"
    | "auth_endpoint"
    | "token_endpoint"
    | "device_authorization_endpoint"
    | "pq_key_exchange"
  >,
): string {
  const grantFlag =
    flow.grant_type === OAuthGrantType.CLIENT_CREDENTIALS ? " --client-credentials" : "";
  const clientId = PLAIN_HINT_WORD.test(flow.client_id) ? flow.client_id : "<client-id>";
  const scopes =
    flow.scopes === undefined
      ? ""
      : flow.scopes.length > 0 && flow.scopes.every((scope) => PLAIN_HINT_WORD.test(scope))
        ? ` --scopes ${flow.scopes.length > 1 ? `"${flow.scopes.join(",")}"` : flow.scopes.join(",")}`
        : " --scopes <scopes>";
  const flags =
    `${grantFlag} --provider ${flow.provider} --client-id ${clientId}${scopes}` +
    (flow.token_endpoint_auth_method === undefined
      ? ""
      : ` --auth-method ${flow.token_endpoint_auth_method}`) +
    optionFlag("--auth-endpoint", flow.auth_endpoint, "<auth-endpoint>") +
    optionFlag("--token-endpoint", flow.token_endpoint, "<token-endpoint>") +
    optionFlag("--device-endpoint", flow.device_authorization_endpoint, "<device-endpoint>") +
    (flow.pq_key_exchange ? " --pq-key-exchange" : "") +
    (flow.project === undefined ? "" : ` --project ${hintWord(flow.project)}`);
  return flow.name.startsWith("-")
    ? `harpoc oauth connect${flags} "--" ${hintWord(flow.name)}`
    : `harpoc oauth connect ${flow.name}${flags}`;
}

export const ROTATE_SECRET_TOOL = {
  name: "rotate_secret",
  config: {
    description:
      "Rotate a secret's value. The new value is collected out-of-band — via a one-time browser form (URL-mode elicitation) when the client supports it, otherwise set separately via CLI. Secret values never pass through the LLM.",
    inputSchema: z.object({
      handle: z.string().describe("Secret handle to rotate"),
    }),
  },
};

export const REVOKE_SECRET_TOOL = {
  name: "revoke_secret",
  config: {
    description: "Permanently revoke a secret (cannot be undone)",
    inputSchema: z.object({
      handle: z.string().describe("Secret handle to revoke"),
    }),
  },
};

/** `undefined` is a `VaultClient` written while `revokeSecret` answered nothing: it tells of no classical CA. */
export function revokedMessage(answer: { classicalRevoked?: true } | undefined): string {
  const revoked = "Secret has been permanently revoked";
  return answer?.classicalRevoked
    ? `${revoked}. The classical Harpoc CA (secret://harpoc-ca-classical) is revoked too.`
    : revoked;
}

export const CHECK_SECRET_HEALTH_TOOL = {
  name: "check_secret_health",
  config: {
    description: "Check vault and secret health status",
    inputSchema: z.object({
      handle: z.string().optional().describe("Optional: check a specific secret (omit for all)"),
    }),
  },
};

export const START_OAUTH_FLOW_TOOL = {
  name: "start_oauth_flow",
  config: {
    description:
      "Create an OAuth provider secret. No client secret is accepted or returned — a confidential client's secret is collected out-of-band, and the browser authorization leg is completed via the CLI. Tokens never pass through the LLM.",
    inputSchema: z.object({
      // The shared field schemas, so the advertised contract IS the enforced
      // one (name-length cap, HTTPS-or-loopback endpoints) — `client_secret`
      // is deliberately absent (config-then-defer).
      name: startOAuthFlowInputSchema.shape.name.describe("Secret name"),
      provider: startOAuthFlowInputSchema.shape.provider.describe("Provider preset (or custom)"),
      grant_type: startOAuthFlowInputSchema.shape.grant_type.describe("OAuth grant type"),
      client_id: startOAuthFlowInputSchema.shape.client_id.describe(
        "OAuth client id (public metadata)",
      ),
      token_endpoint_auth_method: startOAuthFlowInputSchema.shape.token_endpoint_auth_method,
      scopes: startOAuthFlowInputSchema.shape.scopes,
      project: startOAuthFlowInputSchema.shape.project,
      auth_endpoint: startOAuthFlowInputSchema.shape.auth_endpoint,
      token_endpoint: startOAuthFlowInputSchema.shape.token_endpoint,
      device_authorization_endpoint: startOAuthFlowInputSchema.shape.device_authorization_endpoint,
      pq_key_exchange: startOAuthFlowInputSchema.shape.pq_key_exchange.describe(
        "Require a post-quantum key exchange at every connection the vault opens for this secret, the flow's own included (stored in its policy)",
      ),
    }),
  },
};

export const RENEW_CERTIFICATE_TOOL = {
  name: "renew_certificate",
  config: {
    description:
      "Renew a certificate secret via ACME (http-01 on the default port 80). Returns certificate metadata; never key material. The challenge responder's port is not selectable here — `harpoc cert renew --http-port` is the only path that selects one.",
    inputSchema: z.object({
      handle: z.string().describe("Secret handle (secret://[project/]name)"),
    }),
  },
};
