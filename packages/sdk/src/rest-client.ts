import { request as httpRequest } from "node:http";
import type { ClientRequest, IncomingMessage, RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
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
  REST_CONNECT_TIMEOUT_MS,
  REST_USE_CLIENT_TIMEOUT_MS,
  VaultError,
  isErrorCode,
  remoteCodeOf,
} from "@harpoc/shared";
import type { AuditQueryOptions, DecryptedAuditEvent, SecretInfo } from "@harpoc/core";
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
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;

type Send = (options: RequestOptions, answer: (res: IncomingMessage) => void) => ClientRequest;

const SENDERS: ReadonlyMap<string, Send> = new Map<string, Send>([
  ["http:", httpRequest],
  ["https:", httpsRequest],
]);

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

function hasOrigin(url: string, origin: string): boolean {
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

function useTarget(url: string, origin: string): { url: URL; send: Send } | undefined {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  const send = SENDERS.get(parsed.protocol);
  if (
    send === undefined ||
    parsed.origin !== origin ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    return undefined;
  }
  return { url: parsed, send };
}

function unreachable(origin: string, code?: string): VaultError {
  return new VaultError(
    ErrorCode.CONNECTION_REFUSED,
    code === undefined
      ? `Cannot reach the harpoc server at ${origin}`
      : `Cannot reach the harpoc server at ${origin} (${code})`,
  );
}

function unreachedCode(failure: unknown): string | undefined {
  const code = remoteCodeOf(failure);
  return code === "UND_ERR_CONNECT_TIMEOUT" ? "timeout" : code;
}

function endedBeforeAnswer(origin: string): VaultError {
  return new VaultError(
    ErrorCode.CONNECTION_REFUSED,
    `The connection to the harpoc server at ${origin} ended before its answer; the use's outcome is in the audit trail`,
  );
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

  constructor(options: RestClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.token =
      typeof options.token === "string"
        ? options.token.replace(HTTP_WHITESPACE_EDGES, "")
        : options.token;
    this.timeoutMs = options.timeoutMs;
    this.origin = originOf(this.baseUrl);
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

  async revokeSecret(handle: string): Promise<void> {
    await this.request<{ revoked: boolean }>(
      "DELETE",
      `/api/v1/secrets/${this.encodeHandle(handle)}?confirm=true`,
    );
  }

  async useSecret(handle: string, action: UseSecretAction): Promise<UseSecretResponse> {
    return this.requestUse<UseSecretResponse>(`/api/v1/secrets/${this.encodeHandle(handle)}/use`, {
      action,
    });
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
    return this.request<HealthResponse>("GET", "/api/v1/health");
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
    const url = `${this.baseUrl}${path}`;
    if (!hasOrigin(url, this.origin)) throw unreachable(this.origin);
    const timeoutMs = this.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;

    let response: Response;
    try {
      const headers: Record<string, string> = { authorization: bearer(this.token) };
      const init: RequestInit = { method, headers, signal: deadline(timeoutMs) };
      if (body !== undefined) {
        headers["content-type"] = "application/json";
        init.body = serialized(body);
      }
      response = await fetch(url, init);
    } catch (err) {
      if (err instanceof VaultError) throw err;
      if (err instanceof Error && err.name === "TimeoutError") {
        throw deadlinePassed(timeoutMs, method, path);
      }
      throw unreachable(this.origin, unreachedCode(err));
    }

    return readAnswer<T>(response.status, response.ok, () => response.json());
  }

  private async requestUse<T>(path: string, body: unknown): Promise<T> {
    const timeoutMs = this.timeoutMs ?? REST_USE_CLIENT_TIMEOUT_MS;
    const target = useTarget(`${this.baseUrl}${path}`, this.origin);
    if (target === undefined) throw unreachable(this.origin);
    const authorization = bearer(this.token);
    const signal = deadline(timeoutMs);
    const payload = serialized(body);
    return new Promise<T>((resolve, reject) => {
      let req: ClientRequest | undefined;
      let connectTimer: ReturnType<typeof setTimeout> | undefined;
      let written = false;
      let answered = false;
      let settled = false;
      const fail = (code?: string): void => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        req?.destroy();
        if (signal.aborted) reject(deadlinePassed(timeoutMs, "POST", path));
        else reject(written ? endedBeforeAnswer(this.origin) : unreachable(this.origin, code));
      };
      const answer = (res: IncomingMessage): void => {
        answered = true;
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => {
          chunks.push(chunk);
        });
        res.on("error", () => fail());
        res.on("close", () => {
          if (!res.complete) fail();
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          const status = res.statusCode ?? 0;
          const text = Buffer.concat(chunks).toString("utf8");
          readAnswer<T>(status, status >= 200 && status < 300, async () => JSON.parse(text)).then(
            resolve,
            reject,
          );
        });
      };
      try {
        const { hostname, port, path: requestPath } = urlToHttpOptions(target.url);
        const options: RequestOptions = {
          hostname,
          port,
          path: requestPath,
          method: "POST",
          headers: {
            authorization,
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          },
          agent: false,
          signal,
        };
        req = target.send(options, answer);
        connectTimer = setTimeout(() => fail("timeout"), REST_CONNECT_TIMEOUT_MS);
        const connected = target.url.protocol === "https:" ? "secureConnect" : "connect";
        req.on("socket", (socket) => {
          socket.once(connected, () => {
            clearTimeout(connectTimer);
          });
        });
        req.setSocketKeepAlive(true, 60_000);
        req.on("error", (err) => fail(unreachedCode(err)));
        req.on("finish", () => {
          written = true;
        });
        req.on("close", () => {
          if (!answered) fail();
        });
        req.end(payload);
      } catch {
        fail();
      }
    });
  }
}
