import type {
  AccessPolicy,
  AccessPolicyInput,
  Agent,
  AgentPolicy,
  AgentStatusFilter,
  AttachCertificateRequest,
  CertificateImportRequestInput,
  CertificateStatus,
  ConnectionConfig,
  CreateSecretRequest,
  CreateSecretResponse,
  ExpiringCertificateInfo,
  ExpiringOAuthTokenInfo,
  GenerateCsrRequest,
  HealthResponse,
  InjectionPolicy,
  IssuedToken,
  IssuedTokenStatusFilter,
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
import type {
  AuditQueryOptions,
  DecryptedAuditEvent,
  RevokeSecretResult,
  SecretInfo,
} from "@harpoc/core";

/**
 * The wire shape (createSecretInputSchema), with the binary value as bytes —
 * the REST client base64-encodes it in transit.
 */
export type CreateSecretInput = Omit<CreateSecretRequest, "value"> & {
  value?: Uint8Array;
};

/** The wire shape (accessPolicyInputSchema). */
export type GrantPolicyInput = AccessPolicyInput;

export type { HealthResponse };

/** Wire shapes for the v1.4 agent governance inputs — re-exported for callers. */
export type {
  RegisterAgentInput,
  UpdateAgentInput,
  SetAgentPermissionsInput,
} from "@harpoc/shared";

/** Filters for {@link VaultClient.listTokens} (the issued-token registry, v1.4). */
export interface ListTokensOptions {
  agent?: string;
  status?: IssuedTokenStatusFilter;
}

/**
 * `GET /api/v1/health/expiring`: the three lists over the caller-addressable
 * set — the active secrets expiring within `days`, the OAuth access tokens
 * expiring within the hour, and the certificates inside their renewal window.
 */
export interface ExpiringReport {
  expiring: SecretInfo[];
  oauth_refresh_needed: ExpiringOAuthTokenInfo[];
  certificates_nearing_renewal: ExpiringCertificateInfo[];
}

export interface AuditChainReport {
  valid: boolean;
  checked: number;
  firstBrokenId: number | null;
}

/**
 * Declared here rather than imported from `@harpoc/cert-manager`: that package
 * is an optional peer, and `client.ts` must stay loadable — and its
 * declarations emittable — without it installed.
 */
export interface CertificateRef {
  handle: string;
  secretId: string;
}

export interface GeneratedCsrRef {
  handle: string;
  csrPem: string;
}

export interface VaultClient {
  listSecrets(project?: string): Promise<SecretInfo[]>;
  getSecretInfo(handle: string): Promise<SecretInfo>;
  getSecretValue(handle: string): Promise<Uint8Array>;
  createSecret(input: CreateSecretInput): Promise<CreateSecretResponse>;
  rotateSecret(handle: string, newValue: Uint8Array): Promise<void>;
  revokeSecret(handle: string): Promise<RevokeSecretResult>;
  useSecret(handle: string, action: UseSecretAction): Promise<UseSecretResponse>;
  setInjectionPolicy(
    handle: string,
    policy: InjectionPolicy,
    options?: SetInjectionPolicyOptions,
  ): Promise<void>;
  getInjectionPolicy(handle: string): Promise<InjectionPolicy>;
  setMcpServerConfig(handle: string, config: McpServerConfigInput): Promise<void>;
  getMcpServerConfig(handle: string): Promise<McpServerConfig | undefined>;
  deleteMcpServerConfig(handle: string): Promise<boolean>;
  setConnectionConfig(handle: string, config: ConnectionConfig): Promise<void>;
  getConnectionConfig(handle: string): Promise<ConnectionConfig | undefined>;
  deleteConnectionConfig(handle: string): Promise<boolean>;
  grantPolicy(handle: string, input: GrantPolicyInput): Promise<AccessPolicy>;
  revokePolicy(handle: string, policyId: string): Promise<void>;
  listPolicies(handle: string): Promise<AccessPolicy[]>;
  queryAudit(options?: AuditQueryOptions): Promise<DecryptedAuditEvent[]>;
  verifyAuditChain(): Promise<AuditChainReport>;
  registerAgent(input: RegisterAgentInput): Promise<Agent>;
  listAgents(status?: AgentStatusFilter): Promise<Agent[]>;
  getAgent(name: string): Promise<Agent>;
  updateAgent(name: string, input: UpdateAgentInput): Promise<Agent>;
  deactivateAgent(name: string): Promise<{ revoked_tokens: number }>;
  activateAgent(name: string): Promise<Agent>;
  deleteAgent(name: string): Promise<{ revoked_tokens: number; removed_grants: number }>;
  listAgentPolicies(name: string): Promise<AgentPolicy[]>;
  setAgentPermissions(
    name: string,
    handle: string,
    input: SetAgentPermissionsInput,
  ): Promise<SetAgentPermissionsResult>;
  listTokens(options?: ListTokensOptions): Promise<IssuedToken[]>;
  revokeToken(jti: string): Promise<void>;
  lockVault(): Promise<void>;
  getHealth(): Promise<HealthResponse>;
  getExpiringReport(days?: number): Promise<ExpiringReport>;
  startOAuthFlow(input: StartOAuthFlowInput): Promise<OAuthFlowResult>;
  getOAuthStatus(handle: string): Promise<OAuthTokenStatus>;
  refreshOAuthToken(handle: string): Promise<number | null>;
  importCertificate(
    name: string,
    input: Omit<CertificateImportRequestInput, "name">,
  ): Promise<CertificateRef>;
  generateCsr(name: string, input: Omit<GenerateCsrRequest, "name">): Promise<GeneratedCsrRef>;
  attachCertificate(handle: string, input: AttachCertificateRequest): Promise<CertificateStatus>;
  renewCertificate(handle: string): Promise<CertificateStatus>;
  getCertificateStatus(handle: string): Promise<CertificateStatus>;
}
