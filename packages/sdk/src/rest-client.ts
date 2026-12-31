import dns from "node:dns";
import type { LookupAddress } from "node:dns";
import { Agent as HttpAgent, request as httpRequest } from "node:http";
import type { ClientRequest, IncomingMessage, OutgoingHttpHeaders } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import type { RequestOptions } from "node:https";
import type { LookupFunction, Socket } from "node:net";
import { createSecureContext } from "node:tls";
import type { TLSSocket } from "node:tls";
import { urlToHttpOptions } from "node:url";
import type {
  AccessPolicy,
  Agent,
  AgentPolicy,
  AgentStatusFilter,
  AttachCertificateRequest,
  CertificateImportRequestInput,
  CertificateStatus,
  ConnectionConfig,
  CreateSecretResponse,
  GenerateCsrRequest,
  InjectionPolicy,
  IssuedToken,
  McpServerConfig,
  McpServerConfigInput,
  OAuthFlowResult,
  OAuthTokenStatus,
  RegisterAgentInput,
  SetAgentPermissionsInput,
  SetAgentPermissionsResult,
  SetInjectionPolicyOptions,
  StartOAuthFlowInput,
  UpdateAgentInput,
  UseSecretAction,
  UseSecretResponse,
} from "@harpoc/shared";
import {
  ErrorCode,
  HARPOC_VERSION,
  PQ_TLS_GROUPS,
  PQ_TLS_MIN_VERSION,
  REST_CONNECT_TIMEOUT_MS,
  REST_USE_CLIENT_TIMEOUT_MS,
  VaultError,
  isErrorCode,
  isLoopbackAddress,
  isLoopbackName,
  isPqHandshakeRefusal,
  isPqTlsGroup,
  remoteCodeOf,
} from "@harpoc/shared";
import type {
  AuditQueryOptions,
  DecryptedAuditEvent,
  RevokeSecretResult,
  SecretInfo,
} from "@harpoc/core";
import type {
  AuditChainReport,
  CertificateRef,
  CreateSecretInput,
  ExpiringReport,
  GeneratedCsrRef,
  GrantPolicyInput,
  HealthResponse,
  ListTokensOptions,
  VaultClient,
} from "./client.js";

export interface RestClientOptions {
  baseUrl: string;
  token: string;
  /**
   * Deadline of every request in milliseconds. Without it a use has
   * `REST_USE_CLIENT_TIMEOUT_MS` and every other request 30 000.
   */
  timeoutMs?: number;
  /**
   * With `true` every request requires a post-quantum key exchange, a hybrid group on TLS 1.3, and
   * is refused `PQ_KEY_EXCHANGE_REQUIRED` before the token is sent where the server agrees to none,
   * the base URL is `http:` or this Node.js offers none.
   */
  pqKeyExchange?: boolean;
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const USER_AGENT = `harpoc-sdk/${HARPOC_VERSION}`;

type Send = (options: RequestOptions, answer: (res: IncomingMessage) => void) => ClientRequest;

interface Transport {
  send: Send;
  /** One for each request. `agent: false` would build the class that a program put at `globalAgent`. */
  agent: () => HttpAgent;
}

const TRANSPORTS: ReadonlyMap<string, Transport> = new Map<string, Transport>([
  ["http:", { send: httpRequest, agent: () => new HttpAgent({ keepAlive: false }) }],
  ["https:", { send: httpsRequest, agent: () => new HttpsAgent({ keepAlive: false }) }],
]);

interface Target extends Transport {
  url: URL;
}

const CONNECT_BOUND_PASSED = Symbol("connect bound passed");

interface Envelope<T> {
  data?: T;
  error?: unknown;
  message?: unknown;
}

const HTTP_WHITESPACE_EDGES = /^[\t\n\r ]+|[\t\n\r ]+$/g;
const HEADER_VALUE = /^[\t\x20-\x7e\x80-\xff]*$/;
// node's TIMEOUT_MAX: a longer timer is set to 1 ms with a TimeoutOverflowWarning.
const TIMER_MAX_MS = 2_147_483_647;

function originOf(baseUrl: string): string {
  let origin: string;
  try {
    origin = new URL(baseUrl).origin;
  } catch {
    return "the configured address";
  }
  return origin === "null" ? "the configured address" : origin;
}

function targetOf(url: string, origin: string): Target | undefined {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  const transport = TRANSPORTS.get(parsed.protocol);
  if (
    transport === undefined ||
    parsed.origin !== origin ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    return undefined;
  }
  return { url: parsed, ...transport };
}

function unreachable(origin: string, code?: string): VaultError {
  return new VaultError(
    ErrorCode.CONNECTION_REFUSED,
    code === undefined
      ? `Cannot reach the harpoc server at ${origin}`
      : `Cannot reach the harpoc server at ${origin} (${code})`,
  );
}

const NO_PQ_KEY_EXCHANGE = {
  http: "which a connection over http: cannot give",
  node: "and this Node.js offers none (it needs OpenSSL 3.5 or later)",
  refused: "and that server did not agree to one",
} as const;

/**
 * A text of the client's own: under the same code the server hands on the vault's refusal of a
 * secret's target, which asks for another remedy and has its audit row.
 */
function pqKeyExchangeRequired(
  origin: string,
  reason: keyof typeof NO_PQ_KEY_EXCHANGE,
): VaultError {
  return new VaultError(
    ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    `The connection to the harpoc server at ${origin} requires a post-quantum key exchange, ${NO_PQ_KEY_EXCHANGE[reason]}; no request was sent`,
  );
}

function unreachedCode(failure: unknown): string | undefined {
  return failure === CONNECT_BOUND_PASSED ? "timeout" : remoteCodeOf(failure);
}

/** `health` is the one request the server writes no audit row for. */
type RequestKind = "use" | "request" | "health";

const OUTCOME: Readonly<Record<Exclude<RequestKind, "health">, string>> = {
  use: "the server may have carried the use out, and the audit trail shows whether it did",
  request: "the server may have carried the request out, and the audit trail shows whether it did",
};

function endedBeforeAnswer(origin: string, outcome: string, code?: string): VaultError {
  return new VaultError(
    ErrorCode.CONNECTION_REFUSED,
    code === undefined
      ? `The connection to the harpoc server at ${origin} ended before its answer; ${outcome}`
      : `The connection to the harpoc server at ${origin} ended before its answer (${code}); ${outcome}`,
  );
}

function notLoopback(origin: string): VaultError {
  return new VaultError(
    ErrorCode.CONNECTION_REFUSED,
    `Cannot reach the harpoc server at ${origin}: localhost resolves to an address that is not loopback`,
  );
}

/** What the SDK's lookup hands node where the name `localhost` answers off loopback; `fail` tells it by its class. */
class NotLoopback extends Error {}

function noAddress(): NodeJS.ErrnoException {
  return Object.assign(new Error("no address of the asked family"), { code: "ENOTFOUND" });
}

/**
 * The lookup of an `http:` base URL on the name `localhost`: the system's answers, asked once
 * with `all` on `node:dns`, served only where every one is loopback (`isLoopbackAddress`), else
 * a `NotLoopback` failure and no connection. It is the SDK's own, as the SDK imports no value of
 * core (hard rule 8), whose validators judge the name alike.
 */
const loopbackLookup: LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { all: true }, (err, answers: LookupAddress[]) => {
    if (err) {
      callback(err, []);
      return;
    }
    if (answers.some(({ address }) => !isLoopbackAddress(address))) {
      callback(new NotLoopback(), []);
      return;
    }
    const family = typeof options.family === "number" ? options.family : 0;
    const served = answers.filter((answer) => family === 0 || answer.family === family);
    const first = served[0];
    if (first === undefined) callback(noAddress(), []);
    else if (options.all === true) callback(null, served);
    else callback(null, first.address, first.family);
  });
};

type PqTlsPair = Pick<RequestOptions, "ecdhCurve" | "minVersion">;

/**
 * Judged before the dial: over `http:` the token would leave without a key exchange, and a Node
 * that cannot build the pair would leave `tls.connect` with OpenSSL's text. The SDK's own, as it
 * imports no value of core (hard rule 8).
 */
function pqTlsPair(target: URL): PqTlsPair {
  if (target.protocol !== "https:") throw pqKeyExchangeRequired(target.origin, "http");
  const pair = { ecdhCurve: PQ_TLS_GROUPS, minVersion: PQ_TLS_MIN_VERSION } as const;
  try {
    createSecureContext({ ...pair, ca: [] });
  } catch {
    throw pqKeyExchangeRequired(target.origin, "node");
  }
  return pair;
}

function agreedPqGroup(socket: Socket): boolean {
  try {
    const tls = socket as TLSSocket;
    const { name } = tls.getEphemeralKeyInfo() as { name?: unknown };
    return tls.getProtocol() === PQ_TLS_MIN_VERSION && isPqTlsGroup(name);
  } catch {
    return false;
  }
}

function requestOptions(
  { url, agent }: Target,
  method: string,
  headers: OutgoingHttpHeaders,
  signal: AbortSignal,
  lookup?: RequestOptions["lookup"],
  pqTls?: PqTlsPair,
): RequestOptions {
  const { protocol, hostname, port, path } = urlToHttpOptions(url);
  const options: RequestOptions = {
    protocol,
    hostname,
    port,
    path,
    method,
    headers,
    agent: agent(),
    signal,
  };
  if (lookup !== undefined) options.lookup = lookup;
  return { ...options, ...pqTls };
}

function deadlinePassed(ms: number, method: string, path: string): VaultError {
  return new VaultError(
    ErrorCode.INTERNAL_ERROR,
    `Request timed out after ${ms}ms (${method} ${path})`,
  );
}

function bearer(token: string): string {
  if (typeof token !== "string" || !HEADER_VALUE.test(token)) {
    throw VaultError.invalidInput("the token is not a valid header value");
  }
  return `Bearer ${token}`;
}

function deadline(ms: number): AbortSignal {
  if (!Number.isInteger(ms) || ms < 0 || ms > TIMER_MAX_MS) {
    throw VaultError.invalidInput("timeoutMs is out of range");
  }
  return AbortSignal.timeout(ms);
}

function serialized(body: unknown): string {
  try {
    return JSON.stringify(body);
  } catch {
    throw VaultError.invalidInput("the request body cannot be serialized");
  }
}

/**
 * A value's base64, read from a copy that is zeroed after. `Buffer.from` views an `ArrayBuffer`
 * handed against the type: that memory is the caller's and stays.
 */
function base64Of(value: Uint8Array): string {
  const copy = Buffer.from(value);
  try {
    return copy.toString("base64");
  } finally {
    if (copy.buffer !== (value as unknown)) copy.fill(0);
  }
}

function zeroAll(buffers: readonly Buffer[]): void {
  for (const buffer of buffers) buffer.fill(0);
}

function notJson(status: number): VaultError {
  return new VaultError(
    ErrorCode.INTERNAL_ERROR,
    `Server returned non-JSON response (HTTP ${status})`,
  );
}

async function readAnswer<T>(
  status: number,
  ok: boolean,
  read: () => Promise<unknown>,
): Promise<T> {
  let json: unknown;
  try {
    json = await read();
  } catch {
    json = undefined;
  }
  if (typeof json !== "object" || json === null) throw notJson(status);
  const envelope = json as Envelope<T>;
  if (!ok) {
    if (!isErrorCode(envelope.error) || typeof envelope.message !== "string") {
      throw notJson(status);
    }
    throw new VaultError(envelope.error, envelope.message);
  }
  return envelope.data as T;
}

export class RestClient implements VaultClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number | undefined;
  private readonly origin: string;
  private readonly pqKeyExchange: boolean;

  constructor(options: RestClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.token =
      typeof options.token === "string"
        ? options.token.replace(HTTP_WHITESPACE_EDGES, "")
        : options.token;
    this.timeoutMs = options.timeoutMs;
    this.origin = originOf(this.baseUrl);
    // Any truthy value of an untyped caller: read more strictly, the requirement would fail open.
    this.pqKeyExchange = Boolean(options.pqKeyExchange);
  }

  async listSecrets(project?: string): Promise<SecretInfo[]> {
    const params = project ? `?project=${encodeURIComponent(project)}` : "";
    return this.request<SecretInfo[]>("GET", `/api/v1/secrets${params}`);
  }

  async getSecretInfo(handle: string): Promise<SecretInfo> {
    return this.request<SecretInfo>("GET", `/api/v1/secrets/${this.encodeHandle(handle)}`);
  }

  async getSecretValue(handle: string): Promise<Uint8Array> {
    const result = await this.request<{ value: string }>(
      "GET",
      `/api/v1/secrets/${this.encodeHandle(handle)}/value`,
    );
    const decoded = Buffer.from(result.value, "base64");
    try {
      return new Uint8Array(decoded);
    } finally {
      decoded.fill(0);
    }
  }

  async createSecret(input: CreateSecretInput): Promise<CreateSecretResponse> {
    return this.request<CreateSecretResponse>("POST", "/api/v1/secrets", {
      ...input,
      value: input.value ? base64Of(input.value) : undefined,
    });
  }

  async rotateSecret(handle: string, newValue: Uint8Array): Promise<void> {
    await this.request<{ rotated: boolean }>(
      "POST",
      `/api/v1/secrets/${this.encodeHandle(handle)}/rotate`,
      { value: base64Of(newValue) },
    );
  }

  async revokeSecret(handle: string): Promise<RevokeSecretResult> {
    const result = await this.request<
      { revoked: boolean; classical_revoked?: boolean } | undefined
    >("DELETE", `/api/v1/secrets/${this.encodeHandle(handle)}?confirm=true`);
    return result?.classical_revoked === true ? { classicalRevoked: true } : {};
  }

  async useSecret(handle: string, action: UseSecretAction): Promise<UseSecretResponse> {
    return this.send<UseSecretResponse>(
      "use",
      "POST",
      `/api/v1/secrets/${this.encodeHandle(handle)}/use`,
      { action },
    );
  }

  async setInjectionPolicy(
    handle: string,
    policy: InjectionPolicy,
    options?: SetInjectionPolicyOptions,
  ): Promise<void> {
    await this.request<{ updated: boolean }>(
      "PUT",
      `/api/v1/secrets/${this.encodeHandle(handle)}/injection-policy`,
      {
        url_allowlist: policy.url_allowlist,
        command_allowlist: policy.command_allowlist,
        env_allowlist: policy.env_allowlist,
        host_allowlist: policy.host_allowlist,
        response_mode: policy.response_mode,
        response_header_allowlist: policy.response_header_allowlist,
        network_isolation: policy.network_isolation,
        fs_isolation: policy.fs_isolation,
        smtp_recipient_allowlist: policy.smtp_recipient_allowlist,
        imap_read_only: policy.imap_read_only,
        strict_tree_exit: policy.strict_tree_exit,
        proxy: policy.proxy,
        ssh_agent_socket: policy.ssh_agent_socket,
        local_dirs: policy.local_dirs,
        ssh_bootstrap: policy.ssh_bootstrap,
        render: policy.render,
        kept_response_headers: policy.kept_response_headers,
        proxy_path_prefix: policy.proxy_path_prefix,
        pq_key_exchange: policy.pq_key_exchange,
        acknowledge_interpreters: options?.acknowledge_interpreters ?? false,
      },
    );
  }

  async getInjectionPolicy(handle: string): Promise<InjectionPolicy> {
    return this.request<InjectionPolicy>(
      "GET",
      `/api/v1/secrets/${this.encodeHandle(handle)}/injection-policy`,
    );
  }

  async setMcpServerConfig(handle: string, config: McpServerConfigInput): Promise<void> {
    await this.request<{ updated: boolean }>(
      "PUT",
      `/api/v1/secrets/${this.encodeHandle(handle)}/mcp-server`,
      config,
    );
  }

  async getMcpServerConfig(handle: string): Promise<McpServerConfig | undefined> {
    const config = await this.request<McpServerConfig | null>(
      "GET",
      `/api/v1/secrets/${this.encodeHandle(handle)}/mcp-server`,
    );
    return config ?? undefined;
  }

  async deleteMcpServerConfig(handle: string): Promise<boolean> {
    const result = await this.request<{ deleted: boolean }>(
      "DELETE",
      `/api/v1/secrets/${this.encodeHandle(handle)}/mcp-server`,
    );
    return result.deleted;
  }

  async setConnectionConfig(handle: string, config: ConnectionConfig): Promise<void> {
    await this.request<{ updated: boolean }>(
      "PUT",
      `/api/v1/secrets/${this.encodeHandle(handle)}/connection-config`,
      config,
    );
  }

  async getConnectionConfig(handle: string): Promise<ConnectionConfig | undefined> {
    const config = await this.request<ConnectionConfig | null>(
      "GET",
      `/api/v1/secrets/${this.encodeHandle(handle)}/connection-config`,
    );
    return config ?? undefined;
  }

  async deleteConnectionConfig(handle: string): Promise<boolean> {
    const result = await this.request<{ deleted: boolean }>(
      "DELETE",
      `/api/v1/secrets/${this.encodeHandle(handle)}/connection-config`,
    );
    return result.deleted;
  }

  async grantPolicy(handle: string, input: GrantPolicyInput): Promise<AccessPolicy> {
    return this.request<AccessPolicy>(
      "POST",
      `/api/v1/secrets/${this.encodeHandle(handle)}/policies`,
      input,
    );
  }

  async revokePolicy(handle: string, policyId: string): Promise<void> {
    await this.request<{ revoked: boolean }>(
      "DELETE",
      `/api/v1/secrets/${this.encodeHandle(handle)}/policies/${encodeURIComponent(policyId)}`,
    );
  }

  async listPolicies(handle: string): Promise<AccessPolicy[]> {
    return this.request<AccessPolicy[]>(
      "GET",
      `/api/v1/secrets/${this.encodeHandle(handle)}/policies`,
    );
  }

  async queryAudit(options?: AuditQueryOptions): Promise<DecryptedAuditEvent[]> {
    const params = new URLSearchParams();
    if (options?.secretId) params.set("secret_id", options.secretId);
    if (options?.eventType) params.set("event_type", options.eventType);
    if (options?.excludeEventType) params.set("exclude_event_type", options.excludeEventType);
    if (options?.since !== undefined) params.set("since", String(options.since));
    if (options?.until !== undefined) params.set("until", String(options.until));
    if (options?.limit !== undefined) params.set("limit", String(options.limit));
    if (options?.success !== undefined) params.set("success", String(options.success));
    if (options?.principalType) params.set("principal_type", options.principalType);
    if (options?.principalId) params.set("principal_id", options.principalId);

    const qs = params.toString();
    return this.request<DecryptedAuditEvent[]>("GET", `/api/v1/audit${qs ? `?${qs}` : ""}`);
  }

  async verifyAuditChain(): Promise<AuditChainReport> {
    const result = await this.request<{
      valid: boolean;
      checked: number;
      first_broken_id: number | null;
    }>("POST", "/api/v1/audit/verify");
    return {
      valid: result.valid,
      checked: result.checked,
      firstBrokenId: result.first_broken_id,
    };
  }

  async registerAgent(input: RegisterAgentInput): Promise<Agent> {
    return this.request<Agent>("POST", "/api/v1/agents", input);
  }

  async listAgents(status?: AgentStatusFilter): Promise<Agent[]> {
    const params = status ? `?status=${encodeURIComponent(status)}` : "";
    return this.request<Agent[]>("GET", `/api/v1/agents${params}`);
  }

  async getAgent(name: string): Promise<Agent> {
    return this.request<Agent>("GET", `/api/v1/agents/${encodeURIComponent(name)}`);
  }

  async updateAgent(name: string, input: UpdateAgentInput): Promise<Agent> {
    return this.request<Agent>("PUT", `/api/v1/agents/${encodeURIComponent(name)}`, input);
  }

  async deactivateAgent(name: string): Promise<{ revoked_tokens: number }> {
    return this.request<{ revoked_tokens: number }>(
      "POST",
      `/api/v1/agents/${encodeURIComponent(name)}/deactivate`,
    );
  }

  async activateAgent(name: string): Promise<Agent> {
    return this.request<Agent>("POST", `/api/v1/agents/${encodeURIComponent(name)}/activate`);
  }

  async deleteAgent(name: string): Promise<{ revoked_tokens: number; removed_grants: number }> {
    return this.request<{ revoked_tokens: number; removed_grants: number }>(
      "DELETE",
      `/api/v1/agents/${encodeURIComponent(name)}`,
    );
  }

  async listAgentPolicies(name: string): Promise<AgentPolicy[]> {
    return this.request<AgentPolicy[]>(
      "GET",
      `/api/v1/agents/${encodeURIComponent(name)}/policies`,
    );
  }

  async setAgentPermissions(
    name: string,
    handle: string,
    input: SetAgentPermissionsInput,
  ): Promise<SetAgentPermissionsResult> {
    return this.request<SetAgentPermissionsResult>(
      "PUT",
      `/api/v1/agents/${encodeURIComponent(name)}/secrets/${this.encodeHandle(handle)}/permissions`,
      input,
    );
  }

  async listTokens(options?: ListTokensOptions): Promise<IssuedToken[]> {
    const params = new URLSearchParams();
    if (options?.status !== undefined) params.set("status", options.status);
    if (options?.agent) params.set("agent", options.agent);

    const qs = params.toString();
    return this.request<IssuedToken[]>("GET", `/api/v1/tokens${qs ? `?${qs}` : ""}`);
  }

  async revokeToken(jti: string): Promise<void> {
    await this.request<{ revoked: boolean }>("DELETE", `/api/v1/tokens/${encodeURIComponent(jti)}`);
  }

  async lockVault(): Promise<void> {
    await this.request<{ locked: boolean }>("POST", "/api/v1/vault/lock");
  }

  async getHealth(): Promise<HealthResponse> {
    return this.send<HealthResponse>("health", "GET", "/api/v1/health");
  }

  async getExpiringReport(days?: number): Promise<ExpiringReport> {
    const params = days === undefined ? "" : `?days=${encodeURIComponent(String(days))}`;
    return this.request<ExpiringReport>("GET", `/api/v1/health/expiring${params}`);
  }

  async startOAuthFlow(input: StartOAuthFlowInput): Promise<OAuthFlowResult> {
    return this.request<OAuthFlowResult>("POST", "/api/v1/oauth/authorize", input);
  }

  async getOAuthStatus(handle: string): Promise<OAuthTokenStatus> {
    return this.request<OAuthTokenStatus>(
      "GET",
      `/api/v1/oauth/${this.encodeHandle(handle)}/status`,
    );
  }

  async refreshOAuthToken(handle: string): Promise<number | null> {
    const result = await this.request<{ refreshed: boolean; expires_at: number | null }>(
      "POST",
      `/api/v1/oauth/${this.encodeHandle(handle)}/refresh`,
    );
    return result.expires_at;
  }

  async importCertificate(
    name: string,
    input: Omit<CertificateImportRequestInput, "name">,
  ): Promise<CertificateRef> {
    const result = await this.request<{ handle: string; secret_id: string }>(
      "POST",
      "/api/v1/certificates/import",
      { name, ...input },
    );
    return { handle: result.handle, secretId: result.secret_id };
  }

  async generateCsr(
    name: string,
    input: Omit<GenerateCsrRequest, "name">,
  ): Promise<GeneratedCsrRef> {
    const result = await this.request<{ handle: string; csr_pem: string }>(
      "POST",
      "/api/v1/certificates/csr",
      { name, ...input },
    );
    return { handle: result.handle, csrPem: result.csr_pem };
  }

  async attachCertificate(
    handle: string,
    input: AttachCertificateRequest,
  ): Promise<CertificateStatus> {
    return this.request<CertificateStatus>(
      "POST",
      `/api/v1/certificates/${this.encodeHandle(handle)}/attach`,
      input,
    );
  }

  async renewCertificate(handle: string): Promise<CertificateStatus> {
    return this.request<CertificateStatus>(
      "POST",
      `/api/v1/certificates/${this.encodeHandle(handle)}/renew`,
    );
  }

  async getCertificateStatus(handle: string): Promise<CertificateStatus> {
    return this.request<CertificateStatus>(
      "GET",
      `/api/v1/certificates/${this.encodeHandle(handle)}/status`,
    );
  }

  private encodeHandle(handle: string): string {
    // Strip secret:// prefix if present, then URL-encode
    const raw = handle.startsWith("secret://") ? handle.slice("secret://".length) : handle;
    return encodeURIComponent(raw);
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    return this.send<T>("request", method, path, body);
  }

  private async send<T>(
    kind: RequestKind,
    method: string,
    path: string,
    body?: unknown,
  ): Promise<T> {
    const timeoutMs =
      this.timeoutMs ?? (kind === "use" ? REST_USE_CLIENT_TIMEOUT_MS : DEFAULT_REQUEST_TIMEOUT_MS);
    const target = targetOf(`${this.baseUrl}${path}`, this.origin);
    if (target === undefined) throw unreachable(this.origin);
    const pqTls = this.pqKeyExchange ? pqTlsPair(target.url) : undefined;
    const headers: OutgoingHttpHeaders = {
      authorization: bearer(this.token),
      "user-agent": USER_AGENT,
    };
    const signal = deadline(timeoutMs);
    const payload = body === undefined ? undefined : serialized(body);
    if (payload !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(payload);
    }
    return new Promise<T>((resolve, reject) => {
      let req: ClientRequest | undefined;
      let connectTimer: ReturnType<typeof setTimeout> | undefined;
      let status: number | undefined;
      let settled = false;
      let connecting = true;
      const chunks: Buffer[] = [];
      const fail = (failure?: unknown): void => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        req?.destroy();
        zeroAll(chunks);
        if (failure instanceof VaultError) {
          reject(failure);
          return;
        }
        if (failure instanceof NotLoopback) {
          reject(notLoopback(this.origin));
          return;
        }
        const code = unreachedCode(failure);
        if (signal.aborted) reject(deadlinePassed(timeoutMs, method, path));
        else if (kind !== "use" && status !== undefined) reject(notJson(status));
        else if (kind !== "health" && !connecting) {
          // Whether the server has the request is not known here: its reset can come ahead of node's
          // `finish`, or as a failed write, though it has read the request whole.
          reject(endedBeforeAnswer(this.origin, OUTCOME[kind], code));
        } else reject(unreachable(this.origin, code));
      };
      const answer = (res: IncomingMessage): void => {
        const answered = res.statusCode ?? 0;
        status = answered;
        res.on("data", (chunk: Buffer) => {
          if (settled) chunk.fill(0);
          else chunks.push(chunk);
        });
        res.on("error", (err) => {
          fail(err);
        });
        res.on("close", () => {
          if (!res.complete) fail();
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          let joined: Buffer | undefined;
          let text: string;
          try {
            joined = Buffer.concat(chunks);
            text = joined.toString("utf8");
          } catch {
            reject(notJson(answered));
            return;
          } finally {
            joined?.fill(0);
            zeroAll(chunks);
          }
          readAnswer<T>(answered, answered >= 200 && answered < 300, async () =>
            JSON.parse(text),
          ).then(resolve, reject);
        });
      };
      try {
        const judged =
          target.url.protocol === "http:" && isLoopbackName(target.url.hostname)
            ? loopbackLookup
            : undefined;
        const sent = target.send(
          requestOptions(target, method, headers, signal, judged, pqTls),
          answer,
        );
        req = sent;
        const write = (): void => {
          if (payload === undefined) sent.end();
          else sent.end(payload);
        };
        connectTimer = setTimeout(() => {
          fail(CONNECT_BOUND_PASSED);
        }, REST_CONNECT_TIMEOUT_MS);
        const connected = target.url.protocol === "https:" ? "secureConnect" : "connect";
        sent.on("socket", (socket) => {
          socket.once(connected, () => {
            clearTimeout(connectTimer);
            connecting = false;
            if (pqTls === undefined) return;
            if (agreedPqGroup(socket)) write();
            else fail(pqKeyExchangeRequired(this.origin, "refused"));
          });
        });
        sent.setSocketKeepAlive(true, 60_000);
        sent.on("error", (err) => {
          const refused = pqTls !== undefined && connecting && isPqHandshakeRefusal(err);
          fail(refused ? pqKeyExchangeRequired(this.origin, "refused") : err);
        });
        sent.on("close", () => {
          if (status === undefined) fail();
        });
        // Under the requirement the token waits for the judged group, so that nothing of it rests
        // on what node holds back while a handshake runs.
        if (pqTls === undefined) write();
      } catch (err) {
        fail(err);
      }
    });
  }
}
