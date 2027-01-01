import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { Command } from "commander";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import type { RestClientOptions } from "@harpoc/sdk";
import { answerLocalhost } from "@harpoc/test-utils";

const {
  mockEngine,
  mockManager,
  mockCertManager,
  mockClient,
  MockRestClient,
  mockResolveSecretValue,
  mockPromptConfirm,
  mockPromptPassword,
} = vi.hoisted(() => {
  const manager = {
    importCertificate: vi.fn(),
    generateCsr: vi.fn(),
    renewCertificate: vi.fn(),
  };
  const client = {
    listSecrets: vi.fn(),
    getSecretInfo: vi.fn(),
    getSecretValue: vi.fn(),
    createSecret: vi.fn(),
    rotateSecret: vi.fn(),
    revokeSecret: vi.fn(),
    useSecret: vi.fn(),
    getInjectionPolicy: vi.fn(),
    setInjectionPolicy: vi.fn(),
    getMcpServerConfig: vi.fn(),
    setMcpServerConfig: vi.fn(),
    deleteMcpServerConfig: vi.fn(),
    getConnectionConfig: vi.fn(),
    setConnectionConfig: vi.fn(),
    deleteConnectionConfig: vi.fn(),
    grantPolicy: vi.fn(),
    revokePolicy: vi.fn(),
    listPolicies: vi.fn(),
    queryAudit: vi.fn(),
    verifyAuditChain: vi.fn(),
    registerAgent: vi.fn(),
    listAgents: vi.fn(),
    getAgent: vi.fn(),
    updateAgent: vi.fn(),
    deactivateAgent: vi.fn(),
    activateAgent: vi.fn(),
    deleteAgent: vi.fn(),
    setAgentPermissions: vi.fn(),
    listTokens: vi.fn(),
    revokeToken: vi.fn(),
    getOAuthStatus: vi.fn(),
    refreshOAuthToken: vi.fn(),
    importCertificate: vi.fn(),
    generateCsr: vi.fn(),
    attachCertificate: vi.fn(),
    renewCertificate: vi.fn(),
    getCertificateStatus: vi.fn(),
    lockVault: vi.fn(),
  };
  return {
    mockEngine: {
      listSecrets: vi.fn(),
      getSecretInfo: vi.fn(),
      getSecretValue: vi.fn(),
      createSecret: vi.fn(),
      rotateSecret: vi.fn(),
      revokeSecret: vi.fn(),
      useSecret: vi.fn(),
      getInjectionPolicy: vi.fn(),
      setInjectionPolicy: vi.fn(),
      getMcpServerConfig: vi.fn(),
      setMcpServerConfig: vi.fn(),
      deleteMcpServerConfig: vi.fn(),
      getConnectionConfig: vi.fn(),
      setConnectionConfig: vi.fn(),
      deleteConnectionConfig: vi.fn(),
      listPolicies: vi.fn(),
      grantPolicy: vi.fn(),
      revokePolicy: vi.fn(),
      queryAudit: vi.fn(),
      verifyAuditChain: vi.fn(),
      getOAuthTokenStatus: vi.fn(),
      refreshOAuthToken: vi.fn(),
      updateCertificate: vi.fn(),
      getCertificateStatus: vi.fn(),
      registerAgent: vi.fn(),
      getAgent: vi.fn(),
      listAgents: vi.fn(),
      updateAgent: vi.fn(),
      deactivateAgent: vi.fn(),
      activateAgent: vi.fn(),
      deleteAgent: vi.fn(),
      setAgentPermissions: vi.fn(),
      listIssuedTokens: vi.fn(),
      revokeToken: vi.fn(),
      lock: vi.fn(),
      loadSession: vi.fn().mockResolvedValue(true),
      verifyToken: vi.fn(),
      destroy: vi.fn().mockResolvedValue(undefined),
    },
    mockManager: manager,
    mockCertManager: vi.fn(function () {
      return manager;
    }),
    mockClient: client,
    MockRestClient: vi.fn(function () {
      return client;
    }),
    mockResolveSecretValue: vi.fn(),
    mockPromptConfirm: vi.fn(),
    mockPromptPassword: vi.fn(),
  };
});

vi.mock("./utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  createEngine: vi.fn().mockReturnValue(mockEngine),
  vaultDirEntries: vi.fn().mockReturnValue({ regularFile: false, database: true }),
  resolveSecretId: vi.fn().mockResolvedValue("sid-1"),
  refuseEmptyVaultDir: vi.fn(),
}));
vi.mock("./utils/secret-value.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./utils/secret-value.js")>()),
  resolveSecretValue: mockResolveSecretValue,
}));
vi.mock("./utils/prompt.js", () => ({
  promptConfirm: mockPromptConfirm,
  promptPassword: mockPromptPassword,
}));
vi.mock("@harpoc/cert-manager", () => ({ CertManager: mockCertManager }));
// RestClient is built with `new` by the REST-mode hook: a function implementation.
vi.mock("@harpoc/sdk", () => ({ RestClient: MockRestClient }));
// The real token-file reader, spied: the REST-mode hook and `server start` both read through it.
vi.mock("@harpoc/mcp-server", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/mcp-server")>();
  return {
    ...actual,
    readLaunchTokenFile: vi.fn(actual.readLaunchTokenFile),
    createStdioServerFactory: vi.fn(),
  };
});
// Reached only if a root option captured `server start --token-file` again: no real stdio server.
vi.mock("@modelcontextprotocol/server/stdio", () => ({ serveStdio: vi.fn() }));

import { readLaunchTokenFile } from "@harpoc/mcp-server";
import { loadUnlockedEngine } from "./utils/vault-loader.js";
import { buildProgram } from "./program.js";
import { extractRestModeOptions } from "./utils/rest-mode.js";
import { spyCli, type CliSpies } from "./__fixtures__/cli-harness.js";
import {
  OPENSSH_MAGIC,
  coreSshFixturePath,
  opensshArmor,
  opensshEd25519Key,
} from "./__fixtures__/openssh-key.js";

const FIXTURES = new URL("./__fixtures__/certs/", import.meta.url);
const KEY_PATH = fileURLToPath(new URL("rsa-key.pem", FIXTURES));
const CERT_PATH = fileURLToPath(new URL("rsa-cert.pem", FIXTURES));
const CERT_PEM = readFileSync(CERT_PATH, "utf8");

const BASE = "http://127.0.0.1:3000";
const SECURE_BASE = "https://vault.example:3000";
const OVER_HTTP = `Error: [PQ_KEY_EXCHANGE_REQUIRED] The connection to the harpoc server at ${BASE} requires a post-quantum key exchange, which a connection over http: cannot give; no request was sent`;
const NOT_LOADED_WAY_ROUND =
  "The OpenSSH private key is not stored: the vault cannot load it (malformed or truncated, or of a kind the vault does not take), so no SSH use of it would work. --no-decrypt stores it as it is.";
const TOKEN = "rest-mode.jwt";
const CONSTRUCTED = { baseUrl: `${BASE}/`, token: TOKEN };
/** Never created: `ssh-agent status --consumer` probes the one socket path and lists nothing. */
const NO_RUNTIME_DIR = join(tmpdir(), "harpoc-rest-mode-no-runtime-dir");
const NO_ANCHOR_FILE = join(tmpdir(), "harpoc-rest-mode-no-anchor.json");

let dir: string;
let tokenFile: string;
let valueFile: string;
let rest: string[];
let secureRest: string[];

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-rest-mode-"));
  tokenFile = join(dir, "token.jwt");
  valueFile = join(dir, "value.txt");
  writeFileSync(tokenFile, `${TOKEN}\n`);
  writeFileSync(valueFile, "v");
  rest = ["--url", BASE, "--token-file", tokenFile];
  secureRest = ["--url", SECURE_BASE, "--token-file", tokenFile];
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

const INFO = {
  handle: "secret://k",
  name: "k",
  type: "api_key",
  project: null,
  status: "active",
  version: 1,
  createdAt: 1_700_000_000_000,
  updatedAt: 1_700_000_000_000,
  expiresAt: null,
  rotatedAt: null,
};
const CREATED = { handle: "secret://k", secret_id: "sid-1" };
const STORED_POLICY = {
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
// The public key lines of core's injection/__fixtures__/ssh-public-keys.ts (ssh-keygen 10.0p2).
const HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx";
const KEY_A =
  "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=";
const KEY_B =
  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDiRlhkneupuv3jgo1YA59JtrC+7Q9ocZXT54nv4vvv+77sjQ4T/HHrNVmc0ia2WVSMzcUQiBdgrdSYHcUp4P1dlo0Y552j00fGAo1KeQX93kqrQCpIm3QnKeYE4LpWjkdBdKI0xDLiak2HfYfC63uqcz0tNIKO1nQdlETEGe7tSQyVV/2KrIf8fTfRCRzSEXVxb4wgiZmSp4dcBqYYAIYulxSnJQaJr/idz/Md+Adqsz0GQIuspKHhajbpDakIMx+pJYv9LeIyKVFsu0AJMvn+mcz5W5dQpjdd+ECnNj1Kt1+9afM5fXOwakSqPYkX3Z52c9V6Bi4yT4mXIKt5eMrPWkMivj6imynq8WCGWTgZeIH2rFCmfRTiJh4jd70gm7SHCw9As/XER4bcyawV8Wh13sHICyTFpIbtoSHkUFYMJ8fS59ALDICSjypVUL6qUKrhV1lkqfObz4hGJCXk1K2jiE+cuRaq7Bp5qfpmkKMx6KzrdbNeNcSMGV7h+EWTJ9U=";
const BOOTSTRAP_BLOCK = {
  host: "h1.example",
  port: 22,
  user: "ubuntu",
  host_keys: [HOST_KEY],
  install_keys: [KEY_A],
  sudoers: false,
};
const TEMPLATE_PATH = fileURLToPath(new URL("./__fixtures__/render/env.tmpl", import.meta.url));
/** The render entry `env.tmpl` describes with the flags of the `secret render set` row. */
const RENDER_ENTRY = {
  name: "env",
  host: "h1.example",
  port: 22,
  user: "deploy",
  path: "/srv/app/.env",
  host_keys: [HOST_KEY],
  template: "TOKEN={{secret://bot-token}}\n",
};
const RENDER_DIGEST = "7c6a834469ef5a6c2a4b422775e89bf38a601de3f618e3615c684734ca914b66";
const RENDER_KEY_ID = "0193b1c2-0000-7000-8000-000000000001";
const RENDER_APPROVAL = { key: RENDER_KEY_ID, entry: "env", digest: RENDER_DIGEST };
/** A delivering key's policy and a slot's, beside STORED_POLICY. */
const RENDER_KEY_POLICY = {
  ...STORED_POLICY,
  render: { entries: [RENDER_ENTRY], approvals: [] },
};
const RENDER_SLOT_POLICY = {
  ...STORED_POLICY,
  render: { entries: [], approvals: [RENDER_APPROVAL] },
};
const MCP_CONFIG = { server_name: "srv", transport: "http", url: "https://mcp.example.com/mcp" };
/** The config `--name srv --transport http --url …` parses to: the schema adds the default revision. */
const MCP_PARSED = { ...MCP_CONFIG, protocol: "2025-11-25" };
const CONNECTION = { database: { tls_mode: "disable" } };
const POLICY = {
  id: "pol-1-0000-0000",
  secret_id: "sid-1-0000-0000-0000",
  principal_type: "agent",
  principal_id: "bot",
  permissions: ["use"],
  created_at: 1_700_000_000_000,
  expires_at: null,
};
const AGENT = {
  id: "agent-1",
  name: "bot",
  description: null,
  owner: null,
  status: "active",
  created_at: 1_700_000_000_000,
  updated_at: 1_700_000_000_000,
  deactivated_at: null,
  last_active_at: null,
  active_tokens: 2,
  grants: 1,
};
const EVENT = {
  id: 7,
  timestamp: 1_700_000_000_000,
  event_type: "secret.read",
  secret_id: "sid-1",
  principal_type: "agent",
  principal_id: "bot",
  ip_address: null,
  session_id: "0123456789abcdef",
  success: true,
  detail: null,
};
const ISSUED = {
  jti: "jti-1",
  subject: "bot",
  principal_type: "agent",
  agent: "bot",
  scope: ["use", "list"],
  project: null,
  secrets: null,
  label: "ci",
  issued_at: 1_700_000_000_000,
  expires_at: 1_700_086_400_000,
  revoked_at: null,
  status: "active",
};
const OAUTH_STATUS = {
  secret_id: "sid-1",
  provider: "github",
  has_access_token: true,
  access_token_expires_at: 1_700_003_600_000,
  has_refresh_token: false,
  last_refreshed_at: null,
  refresh_status: "no_refresh_token",
  token_endpoint_auth_method: "client_secret_post",
};
const CERT_STATUS = {
  secret_id: "sid-1",
  subject: "CN=fixture.example.com",
  issuer: "CN=fixture.example.com",
  not_before: 1_787_000_000_000,
  not_after: 2_102_000_000_000,
  auto_renew: false,
  renewal_status: "ok",
};
const CSR_PEM = "-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n";
const CHAIN_REPORT = { valid: true, checked: 12, firstBrokenId: null };
const CHAIN_TAIL = {
  format: "harpoc-audit-anchor/1",
  vault_id: "vault-1",
  last_id: 12,
  timestamp: 1_700_000_000_000,
  row_hmac: "ab".repeat(32),
};
const HTTP_ACTION = {
  type: "http",
  method: "GET",
  url: "https://api.example.com/v1",
  injection: { type: "bearer" },
};

let spies: CliSpies;
let stdoutWrite: MockInstance;
let sentValues: string[];

beforeEach(() => {
  vi.clearAllMocks();
  sentValues = [];

  mockEngine.listSecrets.mockReturnValue([INFO]);
  mockEngine.getSecretInfo.mockResolvedValue(INFO);
  mockEngine.getSecretValue.mockResolvedValue(new TextEncoder().encode("s3cret"));
  mockEngine.createSecret.mockResolvedValue(CREATED);
  mockEngine.revokeSecret.mockResolvedValue({});
  mockEngine.useSecret.mockImplementation(async () => ({ type: "http", status: 200, body: "ok" }));
  mockEngine.getInjectionPolicy.mockResolvedValue(STORED_POLICY);
  mockEngine.getMcpServerConfig.mockResolvedValue(MCP_CONFIG);
  mockEngine.deleteMcpServerConfig.mockResolvedValue(true);
  mockEngine.getConnectionConfig.mockResolvedValue(CONNECTION);
  mockEngine.deleteConnectionConfig.mockResolvedValue(true);
  mockEngine.listPolicies.mockReturnValue([POLICY]);
  mockEngine.grantPolicy.mockReturnValue(POLICY);
  mockEngine.queryAudit.mockReturnValue([EVENT]);
  mockEngine.verifyAuditChain.mockReturnValue({ ...CHAIN_REPORT, tail: CHAIN_TAIL });
  mockEngine.getOAuthTokenStatus.mockReturnValue(OAUTH_STATUS);
  mockEngine.refreshOAuthToken.mockResolvedValue(1_700_007_200_000);
  mockEngine.updateCertificate.mockResolvedValue(CERT_STATUS);
  mockEngine.getCertificateStatus.mockReturnValue(CERT_STATUS);
  mockEngine.registerAgent.mockReturnValue(AGENT);
  mockEngine.getAgent.mockReturnValue(AGENT);
  mockEngine.listAgents.mockReturnValue([AGENT]);
  mockEngine.updateAgent.mockReturnValue(AGENT);
  mockEngine.deactivateAgent.mockReturnValue({ revoked_tokens: 2 });
  mockEngine.activateAgent.mockReturnValue(AGENT);
  mockEngine.deleteAgent.mockReturnValue({ revoked_tokens: 2, removed_grants: 1 });
  mockEngine.setAgentPermissions.mockReturnValue({
    policy: POLICY,
    gated_before: true,
    gated_after: false,
  });
  mockEngine.listIssuedTokens.mockReturnValue([ISSUED]);
  mockManager.importCertificate.mockResolvedValue({ handle: "secret://c", secretId: "sid-2" });
  mockManager.generateCsr.mockResolvedValue({
    handle: "secret://c",
    secretId: "sid-2",
    csrPem: CSR_PEM,
  });
  mockManager.renewCertificate.mockResolvedValue(CERT_STATUS);

  mockClient.listSecrets.mockResolvedValue([INFO]);
  mockClient.getSecretInfo.mockResolvedValue(INFO);
  mockClient.getSecretValue.mockResolvedValue(new TextEncoder().encode("s3cret"));
  mockClient.createSecret.mockImplementation(async (input: { value: Uint8Array }) => {
    sentValues.push(Buffer.from(input.value).toString("utf8"));
    return CREATED;
  });
  mockClient.rotateSecret.mockImplementation(async (_handle: string, value: Uint8Array) => {
    sentValues.push(Buffer.from(value).toString("utf8"));
  });
  mockClient.revokeSecret.mockResolvedValue({});
  mockClient.useSecret.mockImplementation(async () => ({ type: "http", status: 200, body: "ok" }));
  mockClient.getInjectionPolicy.mockResolvedValue(STORED_POLICY);
  mockClient.getMcpServerConfig.mockResolvedValue(MCP_CONFIG);
  mockClient.deleteMcpServerConfig.mockResolvedValue(true);
  mockClient.getConnectionConfig.mockResolvedValue(CONNECTION);
  mockClient.deleteConnectionConfig.mockResolvedValue(true);
  mockClient.listPolicies.mockResolvedValue([POLICY]);
  mockClient.grantPolicy.mockResolvedValue(POLICY);
  mockClient.queryAudit.mockResolvedValue([EVENT]);
  mockClient.verifyAuditChain.mockResolvedValue(CHAIN_REPORT);
  mockClient.getOAuthStatus.mockResolvedValue(OAUTH_STATUS);
  mockClient.refreshOAuthToken.mockResolvedValue(1_700_007_200_000);
  mockClient.getCertificateStatus.mockResolvedValue(CERT_STATUS);
  mockClient.attachCertificate.mockResolvedValue(CERT_STATUS);
  mockClient.renewCertificate.mockResolvedValue(CERT_STATUS);
  mockClient.registerAgent.mockResolvedValue(AGENT);
  mockClient.getAgent.mockResolvedValue(AGENT);
  mockClient.listAgents.mockResolvedValue([AGENT]);
  mockClient.updateAgent.mockResolvedValue(AGENT);
  mockClient.deactivateAgent.mockResolvedValue({ revoked_tokens: 2 });
  mockClient.activateAgent.mockResolvedValue(AGENT);
  mockClient.deleteAgent.mockResolvedValue({ revoked_tokens: 2, removed_grants: 1 });
  mockClient.setAgentPermissions.mockResolvedValue({
    policy: POLICY,
    gated_before: true,
    gated_after: false,
  });
  mockClient.listTokens.mockResolvedValue([ISSUED]);
  mockClient.importCertificate.mockResolvedValue({ handle: "secret://c", secretId: "sid-2" });
  mockClient.generateCsr.mockResolvedValue({ handle: "secret://c", csrPem: CSR_PEM });

  mockResolveSecretValue.mockImplementation(async () => Buffer.from("v"));
  mockPromptConfirm.mockResolvedValue(true);

  spies = spyCli();
  stdoutWrite = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});

afterEach(() => {
  spies.restore();
  stdoutWrite.mockRestore();
});

async function run(args: string[]): Promise<void> {
  const program = buildProgram();
  program.exitOverride();
  program.configureOutput({ writeErr: () => {} });
  await program.parseAsync(["node", "harpoc", ...args]);
}

interface Output {
  stdout: string;
  stderr: string;
  written: string;
}

async function capture(args: string[]): Promise<Output> {
  spies.logSpy.mockClear();
  spies.errorSpy.mockClear();
  stdoutWrite.mockClear();
  await run(args);
  return {
    stdout: spies.stdout(),
    stderr: spies.stderr(),
    written: stdoutWrite.mock.calls.map((call) => String(call[0])).join(""),
  };
}

/** Every RestClient member the run reached, with its argument lists. */
function clientCalls(): Record<string, unknown[][]> {
  return Object.fromEntries(
    Object.entries(mockClient)
      .filter(([, member]) => member.mock.calls.length > 0)
      .map(([name, member]) => [name, member.mock.calls]),
  );
}

interface RestRow {
  argv: string[];
  calls: Record<string, unknown[][]>;
  constructed?: Record<string, unknown>;
  restOutput?: Output;
  /** The injection policy both paths read, where the row needs another than STORED_POLICY. */
  stored?: Record<string, unknown>;
}

// Every command the REST mode serves: the RestClient member(s) with the whole argument list,
// no vault loaded, and the same output the in-process path prints for the same data.
const REST_ROWS: RestRow[] = [
  { argv: ["lock"], calls: { lockVault: [[]] } },
  { argv: ["secret", "get", "secret://k"], calls: { getSecretInfo: [["secret://k"]] } },
  {
    argv: ["secret", "get", "secret://k", "--value"],
    calls: { getSecretValue: [["secret://k"]] },
  },
  {
    argv: ["secret", "list", "--project", "p", "--type", "api_key"],
    calls: { listSecrets: [["p"]] },
  },
  {
    argv: ["secret", "set", "k", "--from-file", "<value>"],
    calls: {
      createSecret: [
        [{ name: "k", type: "api_key", project: undefined, value: expect.any(Uint8Array) }],
      ],
    },
  },
  {
    argv: ["secret", "rotate", "secret://k", "--from-file", "<value>"],
    calls: { rotateSecret: [["secret://k", expect.any(Uint8Array)]] },
  },
  {
    argv: ["secret", "delete", "secret://k", "--confirm"],
    calls: { revokeSecret: [["secret://k"]] },
  },
  {
    argv: [
      "secret",
      "use",
      "secret://k",
      "--action",
      "http",
      "--url",
      "https://api.example.com/v1",
    ],
    calls: { useSecret: [["secret://k", HTTP_ACTION]] },
    constructed: CONSTRUCTED,
  },
  {
    argv: [
      "secret",
      "use",
      "secret://k",
      "--action",
      "sftp",
      "--operation",
      "render",
      "--entry",
      "env",
    ],
    calls: { useSecret: [["secret://k", { type: "sftp", operation: "render", entry: "env" }]] },
    constructed: CONSTRUCTED,
  },
  {
    argv: ["secret", "allow", "secret://k", "--show"],
    calls: { getInjectionPolicy: [["secret://k"]] },
  },
  {
    argv: ["secret", "allow", "secret://k", "--url", "https://api.example.com/*"],
    calls: {
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [
        [
          "secret://k",
          { ...STORED_POLICY, url_allowlist: ["https://api.example.com/*"] },
          { acknowledge_interpreters: false },
        ],
      ],
    },
  },
  {
    argv: ["secret", "allow", "secret://k", "--proxy"],
    calls: {
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [
        ["secret://k", { ...STORED_POLICY, proxy: true }, { acknowledge_interpreters: false }],
      ],
    },
  },
  {
    argv: ["secret", "allow", "secret://k", "--ssh-agent-socket"],
    calls: {
      getInjectionPolicy: [["secret://k"]],
      getConnectionConfig: [["secret://k"]],
      setInjectionPolicy: [
        [
          "secret://k",
          { ...STORED_POLICY, ssh_agent_socket: true },
          { acknowledge_interpreters: false },
        ],
      ],
    },
  },
  {
    argv: ["secret", "mcp-server", "secret://k", "--show"],
    calls: { getMcpServerConfig: [["secret://k"]] },
  },
  {
    argv: [
      "secret",
      "mcp-server",
      "secret://k",
      "--name",
      "srv",
      "--transport",
      "http",
      "--url",
      "https://mcp.example.com/mcp",
    ],
    calls: { setMcpServerConfig: [["secret://k", MCP_PARSED]] },
  },
  {
    argv: ["secret", "mcp-server", "secret://k", "--delete"],
    calls: { deleteMcpServerConfig: [["secret://k"]] },
  },
  {
    argv: [
      "secret",
      "mcp-server",
      "secret://k",
      "--delete",
      "--show",
      "--name",
      "srv",
      "--transport",
      "http",
    ],
    calls: { deleteMcpServerConfig: [["secret://k"]] },
  },
  {
    argv: ["secret", "connection", "secret://k", "--show"],
    calls: { getConnectionConfig: [["secret://k"]] },
  },
  {
    argv: ["secret", "connection", "secret://k", "--db-tls", "require"],
    calls: {
      getConnectionConfig: [["secret://k"]],
      setConnectionConfig: [["secret://k", { database: { tls_mode: "require" } }]],
    },
  },
  {
    argv: ["secret", "connection", "secret://k", "--delete"],
    calls: { deleteConnectionConfig: [["secret://k"]] },
  },
  {
    argv: [
      "secret",
      "render",
      "set",
      "secret://k",
      "--entry",
      "env",
      "--host",
      "h1.example",
      "--user",
      "deploy",
      "--path",
      "/srv/app/.env",
      "--host-key",
      HOST_KEY,
      "--template-file",
      TEMPLATE_PATH,
    ],
    calls: {
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [["secret://k", RENDER_KEY_POLICY, { acknowledge_interpreters: false }]],
    },
    restOutput: { stdout: RENDER_DIGEST, stderr: "OK: Render entry set (secret://k)", written: "" },
  },
  {
    argv: ["secret", "render", "remove", "secret://k", "--entry", "env"],
    stored: RENDER_KEY_POLICY,
    calls: {
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [["secret://k", STORED_POLICY, { acknowledge_interpreters: false }]],
    },
  },
  {
    argv: [
      "secret",
      "render",
      "approve",
      "secret://k",
      "--key-id",
      RENDER_KEY_ID,
      "--entry",
      "env",
      "--digest",
      RENDER_DIGEST,
      "--confirm",
    ],
    calls: {
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [["secret://k", RENDER_SLOT_POLICY, { acknowledge_interpreters: false }]],
    },
  },
  {
    argv: ["secret", "render", "revoke", "secret://k", "--key-id", RENDER_KEY_ID, "--entry", "env"],
    stored: RENDER_SLOT_POLICY,
    calls: {
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [["secret://k", STORED_POLICY, { acknowledge_interpreters: false }]],
    },
  },
  {
    argv: ["secret", "render", "list", "secret://k"],
    stored: RENDER_KEY_POLICY,
    calls: { getInjectionPolicy: [["secret://k"]] },
    restOutput: {
      stdout: JSON.stringify(
        {
          entries: [
            {
              name: "env",
              host: "h1.example",
              port: 22,
              user: "deploy",
              path: "/srv/app/.env",
              host_key_fingerprints: ["SHA256:dngXInM6F9ixKWjZmnsLT+7TH7k+7qKeHsHP6BtaKS8"],
              slots: ["secret://bot-token"],
              digest: RENDER_DIGEST,
            },
          ],
          approvals: [],
        },
        null,
        2,
      ),
      stderr: "",
      written: "",
    },
  },
  {
    argv: ["audit", "--event", "secret.read", "--limit", "5"],
    calls: {
      queryAudit: [[{ secretId: undefined, eventType: "secret.read", since: undefined, limit: 5 }]],
    },
  },
  {
    argv: ["audit", "--until", "2026-07-01", "--principal", "agent:x", "--failed", "--detail"],
    calls: {
      queryAudit: [
        [
          {
            until: new Date("2026-07-01").getTime(),
            principalType: "agent",
            principalId: "x",
            success: false,
            limit: 50,
          },
        ],
      ],
    },
  },
  {
    argv: ["audit", "verify"],
    calls: { verifyAuditChain: [[]] },
    restOutput: { stdout: "Audit chain OK — 12 row(s) verified.", stderr: "", written: "" },
  },
  {
    argv: ["auth", "list", "--agent", "bot"],
    calls: { listTokens: [[{ agent: "bot", status: "active" }]] },
  },
  { argv: ["auth", "revoke", "jti-1"], calls: { revokeToken: [["jti-1"]] } },
  {
    argv: [
      "policy",
      "grant",
      "secret://k",
      "--principal-type",
      "agent",
      "--principal-id",
      "bot",
      "--permissions",
      "use,read",
    ],
    calls: {
      grantPolicy: [
        [
          "secret://k",
          {
            principal_type: "agent",
            principal_id: "bot",
            permissions: ["use", "read"],
            expires_at: undefined,
          },
        ],
      ],
    },
  },
  {
    argv: ["policy", "revoke", "pol-1", "--secret", "secret://k"],
    calls: { revokePolicy: [["secret://k", "pol-1"]] },
  },
  { argv: ["policy", "list", "secret://k"], calls: { listPolicies: [["secret://k"]] } },
  {
    argv: ["agent", "register", "bot", "--description", "d"],
    calls: { registerAgent: [[{ name: "bot", description: "d", owner: undefined }]] },
  },
  { argv: ["agent", "list", "--all"], calls: { listAgents: [["all"]] } },
  { argv: ["agent", "show", "bot"], calls: { getAgent: [["bot"]] } },
  {
    argv: ["agent", "update", "bot", "--owner", "ops"],
    calls: {
      getAgent: [["bot"]],
      updateAgent: [["bot", { description: undefined, owner: "ops" }]],
    },
  },
  { argv: ["agent", "deactivate", "bot"], calls: { deactivateAgent: [["bot"]] } },
  { argv: ["agent", "activate", "bot"], calls: { activateAgent: [["bot"]] } },
  {
    argv: ["agent", "delete", "bot", "--confirm"],
    calls: { getAgent: [["bot"]], deleteAgent: [["bot"]] },
  },
  {
    argv: ["agent", "permissions", "bot", "secret://k", "--permissions", "use"],
    calls: {
      setAgentPermissions: [["bot", "secret://k", { permissions: ["use"], expires_at: undefined }]],
    },
  },
  { argv: ["oauth", "status", "secret://k"], calls: { getOAuthStatus: [["secret://k"]] } },
  { argv: ["oauth", "refresh", "secret://k"], calls: { refreshOAuthToken: [["secret://k"]] } },
  { argv: ["oauth", "providers"], calls: {} },
  { argv: ["proxy", "env", "agent", "secret://k"], calls: {} },
  {
    argv: ["ssh-agent", "status", "--consumer", "agent", "--runtime-dir", NO_RUNTIME_DIR],
    calls: {},
  },
  {
    argv: ["cert", "import", "c", "--key", KEY_PATH, "--cert", CERT_PATH],
    calls: {
      importCertificate: [
        [
          "c",
          {
            private_key_pem: "v",
            certificate_pem: CERT_PEM,
            chain_pem: undefined,
            project: undefined,
            renew_before_days: 30,
          },
        ],
      ],
    },
  },
  {
    argv: ["cert", "status", "secret://k"],
    calls: { getCertificateStatus: [["secret://k"]] },
  },
  {
    argv: ["cert", "csr", "c", "--subject", "svc.example.com"],
    calls: {
      generateCsr: [
        [
          "c",
          {
            subject: "svc.example.com",
            sans: undefined,
            algorithm: "ec",
            bits: undefined,
            curve: undefined,
            project: undefined,
          },
        ],
      ],
    },
  },
  {
    argv: ["cert", "csr", "c", "--subject", "svc.example.com", "--curve", "P-256"],
    calls: {
      generateCsr: [["c", { subject: "svc.example.com", algorithm: "ec", curve: "P-256" }]],
    },
  },
  {
    argv: [
      ...["cert", "csr", "c", "--subject", "svc.example.com"],
      ...["--algorithm", "ml-dsa", "--parameter-set", "87"],
    ],
    calls: {
      generateCsr: [["c", { subject: "svc.example.com", algorithm: "ml-dsa", parameter_set: 87 }]],
    },
  },
  { argv: ["cert", "renew", "secret://k"], calls: { renewCertificate: [["secret://k"]] } },
  {
    argv: ["cert", "attach", "secret://k", "--cert", CERT_PATH],
    calls: {
      attachCertificate: [["secret://k", { certificate_pem: CERT_PEM, chain_pem: undefined }]],
    },
  },
];

const withValueFile = (argv: string[]): string[] =>
  argv.map((arg) => (arg === "<value>" ? valueFile : arg));

const FIXTURE_PATH_TITLES = new Map([
  [KEY_PATH, "<key.pem>"],
  [CERT_PATH, "<cert.pem>"],
  [NO_RUNTIME_DIR, "<runtime-dir>"],
  [TEMPLATE_PATH, "<env.tmpl>"],
]);
const titled = (rows: RestRow[]): [string, RestRow][] =>
  rows.map((row) => [row.argv.map((arg) => FIXTURE_PATH_TITLES.get(arg) ?? arg).join(" "), row]);

describe("the REST mode of every REST-capable command (--url / --token-file)", () => {
  describe.each(titled(REST_ROWS))(
    "harpoc --url … %s",
    (_title, { argv, calls, constructed, restOutput, stored }) => {
      it("reaches the RestClient member with the whole argument list, prints what the in-process path prints, loads no vault", async () => {
        if (stored !== undefined) {
          mockEngine.getInjectionPolicy.mockResolvedValue(stored);
          mockClient.getInjectionPolicy.mockResolvedValue(stored);
        }
        const local = await capture(withValueFile(argv));
        vi.mocked(loadUnlockedEngine).mockClear();
        MockRestClient.mockClear();

        const remote = await capture([...rest, ...withValueFile(argv)]);

        expect(MockRestClient.mock.calls).toEqual([[constructed ?? CONSTRUCTED]]);
        expect(clientCalls()).toEqual(calls);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        expect(remote).toEqual(restOutput ?? local);
      });
    },
  );

  it("audit verify --json over REST prints the client's chain report, no tail key", async () => {
    const exitCode = process.exitCode;
    process.exitCode = undefined;
    try {
      const out = await capture([...rest, "audit", "verify", "--json"]);
      expect(out).toEqual({
        stdout: JSON.stringify({ valid: true, checked: 12, firstBrokenId: null }, null, 2),
        stderr: "",
        written: "",
      });
      expect(clientCalls()).toEqual({ verifyAuditChain: [[]] });
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(process.exitCode).toBeUndefined();
    } finally {
      process.exitCode = exitCode;
    }
  });

  it("audit verify over REST reports a broken chain on stderr and sets exit code 1", async () => {
    mockClient.verifyAuditChain.mockResolvedValueOnce({
      valid: false,
      checked: 3,
      firstBrokenId: 4,
    });
    const exitCode = process.exitCode;
    process.exitCode = undefined;
    try {
      const out = await capture([...rest, "audit", "verify"]);
      expect(out).toEqual({
        stdout: "",
        stderr: "Audit chain BROKEN at row 4 — 3 verified.",
        written: "",
      });
      expect(process.exitCode).toBe(1);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    } finally {
      process.exitCode = exitCode;
    }
  });

  describe("secret delete, in-process and over REST", () => {
    const argv = ["secret", "delete", "secret://harpoc-ca", "--confirm"];
    const DELETED = "OK: Secret deleted (secret://harpoc-ca)";
    const PATHS = [
      { path: "in-process", lead: () => [], answers: mockEngine.revokeSecret },
      { path: "over REST", lead: () => rest, answers: mockClient.revokeSecret },
    ];

    it.each(PATHS)(
      "$path: a classical CA that went with the secret is told on one Warning: line ahead of the OK",
      async ({ lead, answers }) => {
        answers.mockResolvedValueOnce({ classicalRevoked: true });

        expect(await capture([...lead(), ...argv])).toEqual({
          stdout: "",
          stderr: [
            "Warning: the classical Harpoc CA (secret://harpoc-ca-classical) is revoked too: it was made beside this Harpoc CA. harpoc proxy ca init makes a new Harpoc CA, and harpoc proxy ca init --classical then a classical one beside it.",
            DELETED,
          ].join("\n"),
          written: "",
        });
        expect(answers).toHaveBeenCalledTimes(1);
      },
    );

    it.each(PATHS)("$path: without the member the OK stands alone", async ({ lead, answers }) => {
      expect(await capture([...lead(), ...argv])).toEqual({
        stdout: "",
        stderr: DELETED,
        written: "",
      });
      expect(answers).toHaveBeenCalledTimes(1);
    });
  });

  it("secret mcp-server --delete over REST prints the in-process line when no config was set", async () => {
    mockEngine.deleteMcpServerConfig.mockResolvedValueOnce(false);
    mockClient.deleteMcpServerConfig.mockResolvedValueOnce(false);
    const argv = ["secret", "mcp-server", "secret://k", "--delete"];
    const local = await capture(argv);
    vi.mocked(loadUnlockedEngine).mockClear();

    const remote = await capture([...rest, ...argv]);

    expect(clientCalls()).toEqual({ deleteMcpServerConfig: [["secret://k"]] });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(remote).toEqual(local);
    expect(remote).toEqual({
      stdout: "",
      stderr: "OK: No MCP server config set (secret://k)",
      written: "",
    });
  });

  it("secret allow --proxy over REST prints the empty-allowlist note before the OK line", async () => {
    await capture([...rest, "secret", "allow", "secret://k", "--proxy"]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Note: secret://k is open to the egress proxy but allowlists no URL — the proxy brokers it to no origin until --url <pattern> adds one.",
      ],
      ["OK: Injection policy updated (secret://k)"],
    ]);
  });

  it("secret allow --proxy-path over REST prints the note of a path position without the proxy opt-in before the OK line, and none beside --proxy", async () => {
    const url = ["--url", "https://api.example.com/*"];
    await capture([...rest, "secret", "allow", "secret://k", "--proxy-path", "bot", ...url]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Note: secret://k names a path position but is not open to the egress proxy — the proxy brokers it nowhere until --proxy opts it in.",
      ],
      ["OK: Injection policy updated (secret://k)"],
    ]);

    await capture([
      ...rest,
      "secret",
      "allow",
      "secret://k",
      "--proxy-path",
      "bot",
      "--proxy",
      ...url,
    ]);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Injection policy updated (secret://k)"]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("secret allow --ssh-agent-socket over REST reads the pin through the route and prints both notes before the OK line", async () => {
    await capture([...rest, "secret", "allow", "secret://k", "--ssh-agent-socket"]);
    expect(mockClient.getConnectionConfig.mock.calls).toEqual([["secret://k"]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Note: secret://k is open to the ssh-agent socket but allowlists no host — the socket signs with it for no host until --host <pattern> adds one.",
      ],
      [
        "Note: secret://k is open to the ssh-agent socket but pins no host key — the socket signs with it for no host until secret connection secret://k --known-host <line> pins one.",
      ],
      ["OK: Injection policy updated (secret://k)"],
    ]);
  });

  it("secret render list over REST writes a path's space separator as a JSON escape", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      render: { entries: [{ ...RENDER_ENTRY, path: "/srv/app/my\u00a0env" }], approvals: [] },
    });
    const out = await capture([...rest, "secret", "render", "list", "secret://k"]);
    expect(spies.logSpy.mock.calls).toHaveLength(1);
    expect(out.stdout).toContain('"path": "/srv/app/my\\u00a0env"');
    expect(out.stdout.includes("\u00a0")).toBe(false);
    expect((JSON.parse(out.stdout) as { entries: { path: string }[] }).entries[0]?.path).toBe(
      "/srv/app/my\u00a0env",
    );
    expect(clientCalls()).toEqual({ getInjectionPolicy: [["secret://k"]] });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("secret render remove over REST removes a stored entry whose slot is over the cap: the guard reads the stored grammar", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      render: {
        entries: [{ ...RENDER_ENTRY, name: "long", template: `{{secret://${"n".repeat(256)}}}` }],
        approvals: [],
      },
    });
    await run([...rest, "secret", "render", "remove", "secret://k", "--entry", "long"]);
    expect(clientCalls()).toEqual({
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [["secret://k", STORED_POLICY, { acknowledge_interpreters: false }]],
    });
  });

  it("sends the value read from --from-file and wipes it after the call (secret set, secret rotate)", async () => {
    await run([...rest, "secret", "set", "k", "--from-file", valueFile]);
    await run([...rest, "secret", "rotate", "secret://k", "--from-file", valueFile]);
    expect(sentValues).toEqual(["v", "v"]);
    const created = mockClient.createSecret.mock.calls[0]?.[0] as { value: Uint8Array };
    const rotated = mockClient.rotateSecret.mock.calls[0]?.[1] as Uint8Array;
    expect([...created.value, ...rotated]).toEqual([0, 0]);
  });

  it("secret set over REST still sends createSecret alone and asks for no listing, a pending secret of the name on the server", async () => {
    mockClient.listSecrets.mockResolvedValue([{ ...INFO, status: "pending" }]);
    await run([...rest, "secret", "set", "k", "--from-file", valueFile]);
    expect(clientCalls()).toEqual({
      createSecret: [
        [{ name: "k", type: "api_key", project: undefined, value: expect.any(Uint8Array) }],
      ],
    });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("takes the two options in either order before the command (--token-file first)", async () => {
    await run(["--token-file", tokenFile, "--url", BASE, "secret", "list"]);
    expect(MockRestClient.mock.calls).toEqual([[CONSTRUCTED]]);
    expect(clientCalls()).toEqual({ listSecrets: [[undefined]] });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("keeps a path prefix of --url and the = forms", async () => {
    await run([`--url=${BASE}/harpoc/`, `--token-file=${tokenFile}`, "secret", "list"]);
    expect(MockRestClient.mock.calls).toEqual([[{ baseUrl: `${BASE}/harpoc/`, token: TOKEN }]]);
  });

  it.each([
    ["before them", (): string[] => ["--pq-key-exchange", ...secureRest]],
    ["behind them", (): string[] => [...secureRest, "--pq-key-exchange"]],
  ])(
    "--pq-key-exchange beside the two options, %s, is the client's pqKeyExchange",
    async (_where, lead) => {
      await run([...lead(), "secret", "list"]);
      expect(MockRestClient.mock.calls).toEqual([
        [{ baseUrl: `${SECURE_BASE}/`, token: TOKEN, pqKeyExchange: true }],
      ]);
      expect(clientCalls()).toEqual({ listSecrets: [[undefined]] });
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );

  it("renders a refusal of the server like the in-process path (the --json envelope)", async () => {
    mockClient.getSecretInfo.mockRejectedValueOnce(
      new VaultError(ErrorCode.ACCESS_DENIED, "Access denied: Token lacks permission: read"),
    );
    await expect(run([...rest, "secret", "get", "secret://k", "--json"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "ACCESS_DENIED",
          message: "Access denied: Token lacks permission: read",
        }),
      ],
    ]);
  });

  it("a server's refusal that holds ESC, a format character, a line feed and a backslash: the Error: line escaped on one line, the --json envelope parsing back to it", async () => {
    const message = "denied \u001b[2K\u202e\nC:\\x \u0430\u0085";
    mockClient.getSecretInfo.mockRejectedValue(new VaultError(ErrorCode.ACCESS_DENIED, message));

    await expect(run([...rest, "secret", "get", "secret://k"])).rejects.toThrow("process.exit");
    await expect(run([...rest, "secret", "get", "secret://k", "--json"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.exitSpy.mock.calls).toEqual([[1], [1]]);
    const [line, envelope = ""] = spies.errorSpy.mock.calls.map(([printed]) => String(printed));
    expect(line).toBe("Error: [ACCESS_DENIED] denied \\x1b[2K\\u202e\\nC:\\x \u0430\\x85");
    expect(envelope).toBe(
      '{"error":"ACCESS_DENIED","message":"denied \\u001b[2K\\u202e\\nC:\\\\x \u0430\\u0085"}',
    );
    expect(JSON.parse(envelope)).toStrictEqual({ error: "ACCESS_DENIED", message });
  });

  it("secret allow --show over REST prints the server's policy through the JSON escape: the values parse back", async () => {
    const policy = {
      ...STORED_POLICY,
      url_allowlist: ["https://h.example/\u001b[2K\u202e\nC:\\x \u0430*"],
      render: {
        entries: [
          {
            ...RENDER_ENTRY,
            path: "/srv/app/my\u3164env",
            template: "A=\u0085\u202e\u0430\nTOKEN={{secret://bot-token}}\n",
          },
        ],
        approvals: [],
      },
    };
    mockClient.getInjectionPolicy.mockResolvedValue(policy);

    const out = await capture([...rest, "secret", "allow", "secret://k", "--show"]);

    expect(spies.logSpy.mock.calls).toHaveLength(1);
    expect(out.stdout).toContain('"https://h.example/\\u001b[2K\\u202e\\nC:\\\\x \u0430*"');
    expect(out.stdout).toContain('"path": "/srv/app/my\\u3164env"');
    expect(["\u0085", "\u202e", "\u3164"].some((char) => out.stdout.includes(char))).toBe(false);
    expect(JSON.parse(out.stdout)).toStrictEqual(policy);
    expect(clientCalls()).toEqual({ getInjectionPolicy: [["secret://k"]] });
  });

  it("an unreachable server is the client's CONNECTION_REFUSED naming the origin, printed with its code", async () => {
    mockClient.listSecrets.mockRejectedValueOnce(
      new VaultError(ErrorCode.CONNECTION_REFUSED, `Cannot reach the harpoc server at ${BASE}`),
    );
    await expect(run([...rest, "secret", "list"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [CONNECTION_REFUSED] Cannot reach the harpoc server at ${BASE}`],
    ]);
  });

  it("a --url on the name localhost whose lookup answers an address off loopback beside 127.0.0.1 is the SDK's CONNECTION_REFUSED naming the reason, printed with its code; the server on 127.0.0.1 is sent nothing", async () => {
    const sdk = await vi.importActual<typeof import("@harpoc/sdk")>("@harpoc/sdk");
    MockRestClient.mockImplementationOnce(function (...args: unknown[]) {
      return new sdk.RestClient(args[0] as RestClientOptions) as unknown as typeof mockClient;
    });
    const seen: string[] = [];
    const server = createHttpServer((req, res) => {
      seen.push(`${String(req.method)} ${String(req.url)}`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: [] }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const base = `http://localhost:${String((server.address() as AddressInfo).port)}`;
    const resolver = answerLocalhost(["127.0.0.1", "203.0.113.7"]);
    try {
      await expect(
        run(["--url", base, "--token-file", tokenFile, "secret", "list"]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          `Error: [CONNECTION_REFUSED] Cannot reach the harpoc server at ${base}: localhost resolves to an address that is not loopback`,
        ],
      ]);
      expect(seen).toEqual([]);
    } finally {
      resolver.restore();
      await new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      });
    }
  });

  it("refuses agent update's set flag beside its clear twin INVALID_INPUT through the --json envelope, the server never contacted", async () => {
    await expect(
      run([
        ...rest,
        "agent",
        "update",
        "bot",
        "--description",
        "d",
        "--clear-description",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "INVALID_INPUT",
          message: "--description and --clear-description are mutually exclusive",
        }),
      ],
    ]);
    expect(clientCalls()).toEqual({});
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  describe("secret render against an answer that holds no render policy this client reads", () => {
    const RENDER_UNREADABLE =
      "the server's answer holds no render policy this client reads; the server may be of another version";
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { render: _omitted, ...withoutRender } = STORED_POLICY;
    const ANSWERS: [string, unknown][] = [
      ["a policy without render", withoutRender],
      ["render: 5", { ...STORED_POLICY, render: 5 }],
      ["null", null],
      [
        "an entry with a field this client does not know",
        {
          ...STORED_POLICY,
          render: { entries: [{ ...RENDER_ENTRY, mode: 0o600 }], approvals: [] },
        },
      ],
    ];
    const COMMANDS: [string, string[]][] = [
      [
        "set",
        [
          "set",
          "secret://k",
          "--entry",
          "env",
          "--host",
          "h1.example",
          "--user",
          "deploy",
          "--path",
          "/srv/app/.env",
          "--host-key",
          HOST_KEY,
          "--template-file",
          TEMPLATE_PATH,
        ],
      ],
      ["remove", ["remove", "secret://k", "--entry", "env"]],
      [
        "approve",
        [
          "approve",
          "secret://k",
          "--key-id",
          RENDER_KEY_ID,
          "--entry",
          "env",
          "--digest",
          RENDER_DIGEST,
          "--confirm",
        ],
      ],
      ["revoke", ["revoke", "secret://k", "--key-id", RENDER_KEY_ID, "--entry", "env"]],
      ["list", ["list", "secret://k"]],
      ["list --template", ["list", "secret://k", "--template", "env"]],
    ];

    it.each<[string, string, string[], unknown]>(
      COMMANDS.flatMap(([command, args]) =>
        ANSWERS.map(([answer, body]): [string, string, string[], unknown] => [
          command,
          answer,
          args,
          body,
        ]),
      ),
    )(
      "secret render %s against %s: INTERNAL_ERROR with the fixed text under --json, nothing written",
      async (command, _answer, args, body) => {
        mockClient.getInjectionPolicy.mockResolvedValue(body);
        await expect(run([...rest, "secret", "render", ...args, "--json"])).rejects.toThrow(
          "process.exit",
        );
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        const lines = spies.errorSpy.mock.calls.map(([line]) => String(line));
        expect(lines.at(-1)).toBe(
          JSON.stringify({ error: "INTERNAL_ERROR", message: RENDER_UNREADABLE }),
        );
        expect(lines).toHaveLength(command === "approve" ? 4 : 1);
        expect(mockClient.getInjectionPolicy.mock.calls).toEqual([["secret://k"]]);
        expect(mockClient.setInjectionPolicy).toHaveBeenCalledTimes(0);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      },
    );

    it("without --json the refusal is the CLI's error line", async () => {
      mockClient.getInjectionPolicy.mockResolvedValue(withoutRender);
      await expect(run([...rest, "secret", "render", "list", "secret://k"])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INTERNAL_ERROR] ${RENDER_UNREADABLE}`]]);
      expect(mockClient.setInjectionPolicy).toHaveBeenCalledTimes(0);
    });
  });
});

describe("the rendering twins print the same bytes in-process and under --url", () => {
  const MODES = ["in-process", "--url"] as const;
  type Mode = (typeof MODES)[number];
  type Printed = ["stdout" | "stderr", string];

  const inMode = (mode: Mode, argv: string[]): string[] =>
    mode === "--url" ? [...rest, ...argv] : argv;

  const printed = async (args: string[]): Promise<Printed[]> => {
    spies.logSpy.mockClear();
    spies.errorSpy.mockClear();
    await run(args);
    const tagged = (spy: MockInstance, stream: Printed[0]) =>
      spy.mock.calls.map((call, i) => {
        const line: Printed = [stream, call.map(String).join(" ")];
        return { at: spy.mock.invocationCallOrder[i] ?? 0, line };
      });
    return [...tagged(spies.logSpy, "stdout"), ...tagged(spies.errorSpy, "stderr")]
      .sort((a, b) => a.at - b.at)
      .map(({ line }) => line);
  };

  const expectBranch = (mode: Mode, runs: number): void => {
    expect(vi.mocked(loadUnlockedEngine).mock.calls.length).toBe(mode === "in-process" ? runs : 0);
    expect(MockRestClient.mock.calls.length).toBe(mode === "--url" ? runs : 0);
  };

  const UPDATED = {
    ...AGENT,
    description: "nightly sync",
    owner: "ops",
    updated_at: 1_700_000_360_000,
  };

  it.each(MODES)(
    "agent update prints the record and its last line, --json the agent (%s)",
    async (mode) => {
      mockEngine.updateAgent.mockReturnValue(UPDATED);
      mockClient.updateAgent.mockResolvedValue(UPDATED);
      const argv = ["agent", "update", "bot", "--owner", "ops"];

      expect(await printed(inMode(mode, argv))).toEqual([
        ["stdout", "Name         bot"],
        ["stdout", "Status       active"],
        ["stdout", "Owner        ops"],
        ["stdout", "Description  nightly sync"],
        ["stdout", "Updated      2023-11-14 22:19:20Z"],
        ["stderr", "OK: Agent updated."],
      ]);
      expect(await printed(inMode(mode, [...argv, "--json"]))).toEqual([
        ["stdout", JSON.stringify(UPDATED, null, 2)],
      ]);
      expectBranch(mode, 2);
    },
  );

  const FIRST_GRANT = {
    policy: { ...POLICY, permissions: ["use", "read"], expires_at: 1_700_003_600_000 },
    gated_before: false,
    gated_after: true,
  };
  const NO_GRANT_LEFT = { policy: null, gated_before: true, gated_after: false };

  it.each(MODES)(
    "agent permissions prints the record, both gating notes and both last lines, --json the result (%s)",
    async (mode) => {
      const argv = ["agent", "permissions", "bot", "secret://k"];
      mockEngine.setAgentPermissions.mockReturnValue(FIRST_GRANT);
      mockClient.setAgentPermissions.mockResolvedValue(FIRST_GRANT);

      expect(await printed(inMode(mode, [...argv, "--permissions", "use,read"]))).toEqual([
        ["stdout", "Agent        bot"],
        ["stdout", "Secret       secret://k"],
        ["stdout", "Permissions  use, read"],
        ["stdout", "Expires      2023-11-14 23:13:20Z"],
        [
          "stderr",
          "Note: secret://k received its first grant — until now no agent or tool token could reach it.",
        ],
        ["stderr", "OK: Permissions set."],
      ]);
      expect(await printed(inMode(mode, [...argv, "--permissions", "use,read", "--json"]))).toEqual(
        [["stdout", JSON.stringify(FIRST_GRANT, null, 2)]],
      );

      mockEngine.setAgentPermissions.mockReturnValue(NO_GRANT_LEFT);
      mockClient.setAgentPermissions.mockResolvedValue(NO_GRANT_LEFT);
      expect(await printed(inMode(mode, [...argv, "--clear"]))).toEqual([
        ["stdout", "Agent        bot"],
        ["stdout", "Secret       secret://k"],
        ["stdout", "Permissions  -"],
        ["stdout", "Expires      -"],
        [
          "stderr",
          "Note: secret://k has no grants left — no agent or tool token can reach it until one is written.",
        ],
        ["stderr", "OK: Permissions cleared."],
      ]);
      expectBranch(mode, 3);
    },
  );

  const GRANTED = { ...POLICY, permissions: ["use", "read"] };
  const GRANTED_EXPIRING = { ...GRANTED, expires_at: 1_700_003_600_000 };

  it.each(MODES)(
    "policy grant prints the record with expires_at null and set and its last line, --json the policy (%s)",
    async (mode) => {
      const argv = [
        "policy",
        "grant",
        "secret://k",
        "--principal-type",
        "agent",
        "--principal-id",
        "bot",
        "--permissions",
        "use,read",
      ];
      mockEngine.grantPolicy.mockReturnValue(GRANTED);
      mockClient.grantPolicy.mockResolvedValue(GRANTED);

      expect(await printed(inMode(mode, argv))).toEqual([
        ["stdout", "Policy ID    pol-1-0000-0000"],
        ["stdout", "Secret       secret://k"],
        ["stdout", "Principal    agent:bot"],
        ["stdout", "Permissions  use, read"],
        ["stdout", "Expires      -"],
        ["stderr", "OK: Policy granted."],
      ]);
      expect(await printed(inMode(mode, [...argv, "--json"]))).toEqual([
        ["stdout", JSON.stringify(GRANTED, null, 2)],
      ]);

      mockEngine.grantPolicy.mockReturnValue(GRANTED_EXPIRING);
      mockClient.grantPolicy.mockResolvedValue(GRANTED_EXPIRING);
      expect(await printed(inMode(mode, [...argv, "--expires", "60"]))).toEqual([
        ["stdout", "Policy ID    pol-1-0000-0000"],
        ["stdout", "Secret       secret://k"],
        ["stdout", "Principal    agent:bot"],
        ["stdout", "Permissions  use, read"],
        ["stdout", "Expires      2023-11-14T23:13:20.000Z"],
        ["stderr", "OK: Policy granted."],
      ]);
      expectBranch(mode, 3);
    },
  );

  it.each(MODES)(
    "policy grant prints an expires_at no Date holds as its number (%s)",
    async (mode) => {
      const unheld = { ...GRANTED, expires_at: 8_640_000_000_000_001 };
      mockEngine.grantPolicy.mockReturnValue(unheld);
      mockClient.grantPolicy.mockResolvedValue(unheld);
      const argv = [
        "policy",
        "grant",
        "secret://k",
        "--principal-type",
        "agent",
        "--principal-id",
        "bot",
        "--permissions",
        "use,read",
      ];

      expect(await printed(inMode(mode, argv))).toEqual([
        ["stdout", "Policy ID    pol-1-0000-0000"],
        ["stdout", "Secret       secret://k"],
        ["stdout", "Principal    agent:bot"],
        ["stdout", "Permissions  use, read"],
        ["stdout", "Expires      8640000000000001"],
        ["stderr", "OK: Policy granted."],
      ]);
      expectBranch(mode, 1);
    },
  );

  const UNATTRIBUTED = {
    id: 8,
    timestamp: 1_700_000_060_000,
    event_type: "vault.unlock",
    secret_id: null,
    principal_type: null,
    principal_id: null,
    ip_address: "127.0.0.1",
    session_id: null,
    success: false,
    detail: null,
  };

  it.each(MODES)(
    "audit prints the table, a NULL principal as -, --json the events (%s)",
    async (mode) => {
      mockEngine.queryAudit.mockReturnValue([UNATTRIBUTED, EVENT]);
      mockClient.queryAudit.mockResolvedValue([UNATTRIBUTED, EVENT]);

      expect(await printed(inMode(mode, ["audit"]))).toEqual([
        [
          "stdout",
          "ID  Time                  Event         Secret  Principal  IP         Session      Success",
        ],
        [
          "stdout",
          "--  --------------------  ------------  ------  ---------  ---------  -----------  -------",
        ],
        [
          "stdout",
          "8   2023-11-14 22:14:20Z  vault.unlock  -       -          127.0.0.1  -            no     ",
        ],
        [
          "stdout",
          "7   2023-11-14 22:13:20Z  secret.read   sid-1   agent:bot  -          01234567...  yes    ",
        ],
      ]);
      expect(await printed(inMode(mode, ["audit", "--json"]))).toEqual([
        ["stdout", JSON.stringify([UNATTRIBUTED, EVENT], null, 2)],
      ]);
      expectBranch(mode, 2);
    },
  );

  it.each(MODES)("audit --detail prints the detail as its last column (%s)", async (mode) => {
    const DETAILED = { ...EVENT, detail: { operation: "x error=NONE", interface: "rest" } };
    mockEngine.queryAudit.mockReturnValue([UNATTRIBUTED, DETAILED]);
    mockClient.queryAudit.mockResolvedValue([UNATTRIBUTED, DETAILED]);

    expect(await printed(inMode(mode, ["audit", "--detail"]))).toEqual([
      [
        "stdout",
        "ID  Time                  Event         Secret  Principal  IP         Session      Success  Detail                                 ",
      ],
      [
        "stdout",
        "--  --------------------  ------------  ------  ---------  ---------  -----------  -------  ---------------------------------------",
      ],
      [
        "stdout",
        "8   2023-11-14 22:14:20Z  vault.unlock  -       -          127.0.0.1  -            no       -                                      ",
      ],
      [
        "stdout",
        '7   2023-11-14 22:13:20Z  secret.read   sid-1   agent:bot  -          01234567...  yes      operation="x error=NONE" interface=rest',
      ],
    ]);
    expectBranch(mode, 1);
  });

  const BROKEN = { valid: false, checked: 3, firstBrokenId: 4 };
  const TAIL_LINE = `Tail link: row 12 · hmac ${"ab".repeat(32)} · 2023-11-14 22:13:20Z`;

  it.each(MODES)(
    "audit verify prints the OK and BROKEN lines, the tail line in-process only, --json the report (%s)",
    async (mode) => {
      const tail: Printed[] = mode === "in-process" ? [["stdout", TAIL_LINE]] : [];
      const exitCode = process.exitCode;
      process.exitCode = undefined;
      try {
        expect(await printed(inMode(mode, ["audit", "verify"]))).toEqual([
          ...tail,
          ["stdout", "Audit chain OK — 12 row(s) verified."],
        ]);
        expect(await printed(inMode(mode, ["audit", "verify", "--json"]))).toEqual([
          [
            "stdout",
            JSON.stringify(
              mode === "in-process" ? { ...CHAIN_REPORT, tail: CHAIN_TAIL } : CHAIN_REPORT,
              null,
              2,
            ),
          ],
        ]);
        expect(process.exitCode).toBeUndefined();

        mockEngine.verifyAuditChain.mockReturnValue({ ...BROKEN, tail: CHAIN_TAIL });
        mockClient.verifyAuditChain.mockResolvedValue(BROKEN);
        expect(await printed(inMode(mode, ["audit", "verify"]))).toEqual([
          ...tail,
          ["stderr", "Audit chain BROKEN at row 4 — 3 verified."],
        ]);
        expect(process.exitCode).toBe(1);
        expectBranch(mode, 3);
      } finally {
        process.exitCode = exitCode;
      }
    },
  );
});

describe("the input refusals of the REST-capable commands under --url", () => {
  const refusals: { label: string; refusal: () => { argv: string[]; message: string } }[] = [
    {
      label: "cert attach with an empty --cert",
      refusal: () => ({
        argv: ["cert", "attach", "secret://k", "--cert", "", "--json"],
        message: "--cert requires a path to a certificate PEM file.",
      }),
    },
    {
      label: "cert import with a missing certificate file",
      refusal: () => {
        const missing = join(dir, "missing-cert.pem");
        return {
          argv: ["cert", "import", "c", "--key", KEY_PATH, "--cert", missing, "--json"],
          message: `Cannot read certificate file: ${missing}`,
        };
      },
    },
    {
      label: "cert csr with an invalid --algorithm",
      refusal: () => ({
        argv: ["cert", "csr", "c", "--subject", "svc.example.com", "--algorithm", "dsa", "--json"],
        message: 'Invalid algorithm "dsa". Must be one of: rsa, ec, ml-dsa.',
      }),
    },
    {
      label: "secret set with an invalid --type",
      refusal: () => ({
        argv: ["secret", "set", "k", "--type", "nope", "--json"],
        message: 'Invalid secret type: "nope". Valid: api_key, oauth_token, certificate',
      }),
    },
    {
      label: "secret use with an unknown --action",
      refusal: () => ({
        argv: ["secret", "use", "secret://k", "--action", "bogus", "--json"],
        message:
          '--action must be one of: http | process | mcp | database | git | ssh | smtp | imap | websocket | sftp | docker_registry (got "bogus")',
      }),
    },
  ];

  it.each(refusals)(
    "refuses $label through the INVALID_INPUT envelope, the server never contacted",
    async ({ refusal }) => {
      const { argv, message } = refusal();
      await expect(run([...rest, ...argv])).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [JSON.stringify({ error: "INVALID_INPUT", message })],
      ]);
      expect(clientCalls()).toEqual({});
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );
});

describe("the key import under --url: an OpenSSH key the use-time loader refuses", () => {
  let cutFile: string;
  let foreignBehindFile: string;
  let ownBehind: string;
  let ownBehindFile: string;

  beforeAll(() => {
    cutFile = join(dir, "id_cut");
    writeFileSync(cutFile, opensshArmor(OPENSSH_MAGIC));
    foreignBehindFile = join(dir, "id_foreign_behind");
    writeFileSync(foreignBehindFile, `#\n${opensshEd25519Key({ foreignPublicSection: true })}`);
    ownBehind = `#\n${opensshEd25519Key()}`;
    ownBehindFile = join(dir, "id_own_behind");
    writeFileSync(ownBehindFile, ownBehind);
  });

  beforeEach(async () => {
    const actual =
      await vi.importActual<typeof import("./utils/secret-value.js")>("./utils/secret-value.js");
    mockResolveSecretValue.mockImplementation(actual.resolveSecretValue);
  });

  it.each<[string, () => string[], string]>([
    ["secret set", () => ["secret", "set", "k", "--from-file", cutFile], NOT_LOADED_WAY_ROUND],
    [
      "secret rotate",
      () => ["secret", "rotate", "secret://k", "--from-file", cutFile],
      NOT_LOADED_WAY_ROUND,
    ],
    [
      "cert import --key",
      () => ["cert", "import", "c", "--key", cutFile, "--cert", CERT_PATH],
      "cert import --key: the file holds an OpenSSH private key; give the certificate's key as PEM (PKCS#8, PKCS#1 or SEC1)",
    ],
    [
      "secret set of a refused container behind a line that holds no base64 character",
      () => ["secret", "set", "k", "--from-file", foreignBehindFile],
      NOT_LOADED_WAY_ROUND,
    ],
    [
      "secret rotate of a refused container behind a line that holds no base64 character",
      () => ["secret", "rotate", "secret://k", "--from-file", foreignBehindFile],
      NOT_LOADED_WAY_ROUND,
    ],
  ])(
    "%s is refused INVALID_INPUT in the import's own words, the server never contacted",
    async (_label, argv, message) => {
      await expect(run([...rest, ...argv()])).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${message}`]]);
      expect(clientCalls()).toEqual({});
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );

  it("secret set and secret rotate send the file's bytes under --no-decrypt", async () => {
    await run([...rest, "secret", "set", "k", "--from-file", cutFile, "--no-decrypt"]);
    await run([...rest, "secret", "rotate", "secret://k", "--from-file", cutFile, "--no-decrypt"]);
    expect(sentValues).toEqual([opensshArmor(OPENSSH_MAGIC), opensshArmor(OPENSSH_MAGIC)]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("secret set and secret rotate send a container the loader takes behind a line that holds no base64 character byte for byte", async () => {
    await run([...rest, "secret", "set", "k", "--from-file", ownBehindFile]);
    await run([...rest, "secret", "rotate", "secret://k", "--from-file", ownBehindFile]);
    expect(sentValues.map((sent) => sent === ownBehind)).toEqual([true, true]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });
});

describe("the key import under --url: a key's algorithm and class", () => {
  beforeEach(async () => {
    const actual =
      await vi.importActual<typeof import("./utils/secret-value.js")>("./utils/secret-value.js");
    mockResolveSecretValue.mockImplementation(actual.resolveSecretValue);
  });

  const COMMANDS = [
    {
      command: "secret set",
      argv: ["secret", "set", "k"],
      ok: "OK: Secret 'k' created (secret://k)",
      request: {
        createSecret: [
          [{ name: "k", type: "api_key", project: undefined, value: expect.any(Uint8Array) }],
        ],
      },
    },
    {
      command: "secret rotate",
      argv: ["secret", "rotate", "secret://k"],
      ok: "OK: Secret rotated (secret://k)",
      request: { rotateSecret: [["secret://k", expect.any(Uint8Array)]] },
    },
  ];

  it.each(
    COMMANDS.flatMap((command) => [
      { ...command, key: "ecdsa384_openssh" as const, line: "Key: EC P-384 (classical)" },
      { ...command, key: "rsa_pem" as const, line: "Key: RSA 2048 (flagged)" },
    ]),
  )(
    "$command prints one line for $key before its request, which carries the file's bytes and nothing new",
    async ({ argv, ok, request, key, line }) => {
      const file = coreSshFixturePath(key);
      await run([...rest, ...argv, "--from-file", file]);

      expect(spies.errorSpy.mock.calls).toEqual([[line], [ok]]);
      expect(spies.stdout()).toBe("");
      expect(sentValues.map((sent) => sent === readFileSync(file, "utf8"))).toEqual([true]);
      expect(clientCalls()).toEqual(request);
      const sentAt = [mockClient.createSecret, mockClient.rotateSecret].flatMap(
        (call) => call.mock.invocationCallOrder,
      );
      expect(spies.errorSpy.mock.invocationCallOrder[0]).toBeLessThan(sentAt[0] as number);
    },
  );

  it.each(COMMANDS)(
    "$command prints no such line under --no-decrypt, nor for a value that is no key",
    async ({ argv, ok }) => {
      const file = coreSshFixturePath("ecdsa384_openssh");
      await run([...rest, ...argv, "--from-file", file, "--no-decrypt"]);
      await run([...rest, ...argv, "--from-file", valueFile]);

      expect(spies.errorSpy.mock.calls).toEqual([[ok], [ok]]);
    },
  );

  it("secret set --json prints the line on standard error, and on standard output the server's answer as it was", async () => {
    await run([
      ...rest,
      ...["secret", "set", "k", "--from-file", coreSshFixturePath("rsa_pem"), "--json"],
    ]);

    expect(spies.stdout()).toBe(JSON.stringify(CREATED, null, 2));
    expect(spies.errorSpy.mock.calls).toEqual([["Key: RSA 2048 (flagged)"]]);
  });
});

describe("audit's filters under --url are judged before any request", () => {
  it.each([
    {
      kind: "unknown",
      option: "--event",
      typed: "secret.raed",
      message: "--event: not an audit event type",
    },
    {
      kind: "unknown",
      option: "--exclude-event",
      typed: "secret.raed",
      message: "--exclude-event: not an audit event type",
    },
    {
      kind: "unknown",
      option: "--secret",
      typed: "not-an-id",
      message: "--secret: not a secret id",
    },
    { kind: "empty", option: "--event", typed: "", message: "--event: not an audit event type" },
    { kind: "empty", option: "--secret", typed: "", message: "--secret: not a secret id" },
    {
      kind: "unknown",
      option: "--until",
      typed: "banana",
      message: "--until must be a valid date (e.g. 2026-07-01 or 2026-07-01T12:00:00Z)",
    },
    {
      kind: "early",
      option: "--since",
      typed: "1969-12-31T23:59:59.999Z",
      message: "--since must not be earlier than 1970-01-01T00:00:00Z",
    },
    {
      kind: "early",
      option: "--until",
      typed: "1969-12-31T23:59:59.999Z",
      message: "--until must not be earlier than 1970-01-01T00:00:00Z",
    },
    {
      kind: "typeless",
      option: "--principal",
      typed: "x",
      message: "--principal: not <type>:<id> (the type agent, tool, project or user)",
    },
    {
      kind: "unknown-type",
      option: "--principal",
      typed: "robot:x",
      message: "--principal: not <type>:<id> (the type agent, tool, project or user)",
    },
    {
      kind: "unsafe",
      option: "--limit",
      typed: "9007199254740992",
      message: "--limit must be at most 9007199254740991",
    },
  ])(
    "refuses an $kind $option value as the fixed INVALID_INPUT envelope, the server never contacted",
    async ({ option, typed, message }) => {
      await expect(run([...rest, "audit", option, typed, "--json"])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(typed !== "" && `${spies.stdout()}\n${spies.stderr()}`.includes(typed)).toBe(false);
      expect(spies.errorSpy.mock.calls).toEqual([
        [JSON.stringify({ error: "INVALID_INPUT", message })],
      ]);
      expect(clientCalls()).toEqual({});
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );

  it.each([
    ["--event", "eventType"],
    ["--exclude-event", "excludeEventType"],
  ] as const)(
    "every AuditEventType member passes %s and reaches the client as %s",
    async (option, key) => {
      const members = Object.values(AuditEventType);
      for (const member of members) {
        await run([...rest, "audit", option, member, "--json"]);
      }
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      expect(
        mockClient.queryAudit.mock.calls.map((call) => (call[0] as Record<string, unknown>)[key]),
      ).toEqual(members);
    },
  );

  it("a secret id passes --secret and reaches the client as secretId", async () => {
    const secretId = "0190c9d2-7b4a-7c3e-8f12-3456789abcde";
    await run([...rest, "audit", "--secret", secretId, "--json"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(clientCalls()).toEqual({
      queryAudit: [[{ secretId, eventType: undefined, since: undefined, limit: 50 }]],
    });
  });

  it("--since and --until both at 1970-01-01T00:00:00Z reach the client as 0", async () => {
    const epoch = "1970-01-01T00:00:00Z";
    await expect(
      run([...rest, "audit", "--since", epoch, "--until", epoch, "--json"]),
    ).resolves.toBeUndefined();
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(clientCalls()).toEqual({ queryAudit: [[{ since: 0, until: 0, limit: 50 }]] });
  });

  it("--limit 9007199254740991, Number.MAX_SAFE_INTEGER, reaches the client as that number", async () => {
    await run([...rest, "audit", "--limit", "9007199254740991", "--json"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(clientCalls()).toEqual({ queryAudit: [[{ limit: 9007199254740991 }]] });
  });
});

describe("secret allow under --url: each of the 19 flag groups alone is a set", () => {
  it.each<{ flag: string; args: string[]; set: Record<string, unknown> }>([
    { flag: "--command", args: ["--command", "git"], set: { command_allowlist: ["git"] } },
    {
      flag: "--url",
      args: ["--url", "https://api.example.com/*"],
      set: { url_allowlist: ["https://api.example.com/*"] },
    },
    { flag: "--host", args: ["--host", "localhost"], set: { host_allowlist: ["localhost"] } },
    { flag: "--env", args: ["--env", "HOME"], set: { env_allowlist: ["HOME"] } },
    {
      flag: "--response-header",
      args: ["--response-header", "Content-Type"],
      set: { response_header_allowlist: ["Content-Type"] },
    },
    {
      flag: "--response-mode",
      args: ["--response-mode", "status_only"],
      set: { response_mode: "status_only" },
    },
    {
      flag: "--network-isolation",
      args: ["--network-isolation"],
      set: { network_isolation: true },
    },
    { flag: "--fs-isolation", args: ["--fs-isolation"], set: { fs_isolation: true } },
    {
      flag: "--recipient",
      args: ["--recipient", "*@d.e"],
      set: { smtp_recipient_allowlist: ["*@d.e"] },
    },
    { flag: "--imap-read-only", args: ["--imap-read-only"], set: { imap_read_only: true } },
    { flag: "--strict-tree-exit", args: ["--strict-tree-exit"], set: { strict_tree_exit: true } },
    { flag: "--proxy", args: ["--proxy"], set: { proxy: true } },
    { flag: "--ssh-agent-socket", args: ["--ssh-agent-socket"], set: { ssh_agent_socket: true } },
    { flag: "--pq-key-exchange", args: ["--pq-key-exchange"], set: { pq_key_exchange: true } },
    {
      flag: "--keep-response-header",
      args: ["--keep-response-header", "X-RateLimit-Remaining"],
      set: { kept_response_headers: ["x-ratelimit-remaining"] },
    },
    {
      flag: "--no-keep-response-header",
      args: ["--no-keep-response-header"],
      set: { kept_response_headers: [] },
    },
    { flag: "--proxy-path", args: ["--proxy-path"], set: { proxy_path_prefix: "" } },
    { flag: "--no-proxy-path", args: ["--no-proxy-path"], set: { proxy_path_prefix: null } },
    { flag: "--local-dir", args: ["--local-dir", "/srv/out"], set: { local_dirs: ["/srv/out"] } },
    { flag: "--clear", args: ["--clear"], set: {} },
    { flag: "--clear-bootstrap", args: ["--clear-bootstrap"], set: { ssh_bootstrap: null } },
  ])("$flag alone is a set, not a show", async ({ args, set }) => {
    await run([...rest, "secret", "allow", "secret://k", ...args]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      ["secret://k", { ...STORED_POLICY, ...set }, { acknowledge_interpreters: false }],
    ]);
    expect(spies.stdout()).toBe("");
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--acknowledge-interpreter alone is a show, not a set", async () => {
    await run([...rest, "secret", "allow", "secret://k", "--acknowledge-interpreter"]);
    expect(clientCalls()).toEqual({ getInjectionPolicy: [["secret://k"]] });
    expect(spies.stdout()).toBe(JSON.stringify(STORED_POLICY, null, 2));
  });
});

describe("secret allow under --url: a stored pq_key_exchange", () => {
  it("the pair omitted: the PUT carries the stored true unchanged beside another flag", async () => {
    const stored = { ...STORED_POLICY, pq_key_exchange: true };
    mockClient.getInjectionPolicy.mockResolvedValue({ ...stored });
    await run([...rest, "secret", "allow", "secret://k", "--url", "https://api.example.com/*"]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...stored, url_allowlist: ["https://api.example.com/*"] },
        { acknowledge_interpreters: false },
      ],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow under --url: --keep-response-header and --proxy-path", () => {
  const STORED_WITH_FIELDS = {
    ...STORED_POLICY,
    kept_response_headers: ["x-old-*"],
    proxy_path_prefix: "bot",
  };

  it("the PUT carries both fields as the flags set them, the entries in lower case", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      kept_response_headers: ["x-old-*"],
      proxy_path_prefix: null,
    });
    await run([
      ...rest,
      "secret",
      "allow",
      "secret://k",
      "--keep-response-header",
      "X-RateLimit-*",
      "--proxy-path",
      "bot",
    ]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, kept_response_headers: ["x-ratelimit-*"], proxy_path_prefix: "bot" },
        { acknowledge_interpreters: false },
      ],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("the pair omitted: the PUT carries a stored list and prefix unchanged", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({ ...STORED_WITH_FIELDS });
    await run([...rest, "secret", "allow", "secret://k", "--url", "https://api.example.com/*"]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_WITH_FIELDS, url_allowlist: ["https://api.example.com/*"] },
        { acknowledge_interpreters: false },
      ],
    ]);
  });

  it("--clear beside --proxy-path: the PUT carries the cleared list and the prefix given", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({ ...STORED_WITH_FIELDS });
    await run([...rest, "secret", "allow", "secret://k", "--clear", "--proxy-path", "tg"]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, proxy_path_prefix: "tg" },
        { acknowledge_interpreters: false },
      ],
    ]);
  });

  it.each<[string, string[], string]>([
    [
      "--no-keep-response-header beside --keep-response-header",
      ["--keep-response-header", "x-a", "--no-keep-response-header"],
      "Error: [INVALID_INPUT] --no-keep-response-header conflicts with --keep-response-header",
    ],
    [
      "--no-proxy-path taken as the entry",
      ["--keep-response-header", "--no-proxy-path"],
      "Error: [INVALID_INPUT] --keep-response-header: a flag, not an entry",
    ],
  ])("refused before any request, as in-process: %s", async (_case, args, line) => {
    mockClient.getInjectionPolicy.mockResolvedValue({ ...STORED_WITH_FIELDS });
    await expect(run([...rest, "secret", "allow", "secret://k", ...args])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(clientCalls()).toEqual({});
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an entry that can name only a header never kept is sent, and the server's refusal printed", async () => {
    const text = "kept_response_headers names a header that is never kept";
    mockClient.setInjectionPolicy.mockRejectedValueOnce(VaultError.invalidInput(text));
    await expect(
      run([...rest, "secret", "allow", "secret://k", "--keep-response-header", "Authorization"]),
    ).rejects.toThrow("process.exit");
    expect(clientCalls()).toEqual({
      getInjectionPolicy: [["secret://k"]],
      setInjectionPolicy: [
        [
          "secret://k",
          { ...STORED_POLICY, kept_response_headers: ["authorization"] },
          { acknowledge_interpreters: false },
        ],
      ],
    });
    expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${text}`]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow under --url: a flag after --response-header", () => {
  it("is refused as in-process, before any request", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, proxy: true });
    await expect(
      run([...rest, "secret", "allow", "secret://k", "--response-header", "--no-proxy"]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [INVALID_INPUT] --response-header: a flag, not a header name"],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(clientCalls()).toEqual({});
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow under --url: a flag after --command, --url or --host", () => {
  it.each<[string, string[], string]>([
    [
      "--no-proxy taken as the command",
      ["--command", "--no-proxy"],
      "Error: [INVALID_INPUT] --command: a flag, not a command",
    ],
    [
      "--show taken as the URL pattern",
      ["--url", "--show"],
      "Error: [INVALID_INPUT] --url: a flag, not a URL pattern",
    ],
    [
      "--network-isolation taken as the host",
      ["--host", "--network-isolation"],
      "Error: [INVALID_INPUT] --host: a flag, not a host",
    ],
  ])("refused before any request, as in-process: %s", async (_case, args, line) => {
    mockClient.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, proxy: true });
    await expect(run([...rest, "secret", "allow", "secret://k", ...args])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(clientCalls()).toEqual({});
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow under --url: each bootstrap flag alone is a set on a stored block", () => {
  const STORED = { ...STORED_POLICY, ssh_bootstrap: BOOTSTRAP_BLOCK };

  beforeEach(() => {
    mockClient.getInjectionPolicy.mockResolvedValue(STORED);
  });

  it.each<{ flag: string; args: string[]; set: Record<string, unknown> }>([
    {
      flag: "--bootstrap-host",
      args: ["--bootstrap-host", "h2.example"],
      set: { host: "h2.example" },
    },
    { flag: "--bootstrap-port", args: ["--bootstrap-port", "2222"], set: { port: 2222 } },
    { flag: "--bootstrap-user", args: ["--bootstrap-user", "deploy"], set: { user: "deploy" } },
    {
      flag: "--bootstrap-host-key",
      args: ["--bootstrap-host-key", KEY_B],
      set: { host_keys: [KEY_B] },
    },
    { flag: "--bootstrap-key", args: ["--bootstrap-key", KEY_B], set: { install_keys: [KEY_B] } },
    { flag: "--bootstrap-sudoers", args: ["--bootstrap-sudoers"], set: { sudoers: true } },
  ])("$flag alone is a set, not a show", async ({ args, set }) => {
    await run([...rest, "secret", "allow", "secret://k", ...args]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED, ssh_bootstrap: { ...BOOTSTRAP_BLOCK, ...set } },
        { acknowledge_interpreters: false },
      ],
    ]);
    expect(spies.stdout()).toBe("");
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow under --url: the bootstrap flags are judged as in-process", () => {
  it.each<[string, string[], string]>([
    [
      "--clear-bootstrap beside a bootstrap flag",
      ["--clear-bootstrap", "--bootstrap-host", "h2.example"],
      "Error: [INVALID_INPUT] --clear-bootstrap conflicts with --bootstrap-host",
    ],
    [
      "a port that is no decimal number",
      ["--bootstrap-port", "0x16"],
      'Error: [INVALID_INPUT] Invalid bootstrap-port "0x16". Must be 1-65535.',
    ],
  ])("refused before any request, on a stored block too: %s", async (_case, args, line) => {
    mockClient.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      ssh_bootstrap: BOOTSTRAP_BLOCK,
    });
    await expect(run([...rest, "secret", "allow", "secret://k", ...args])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(clientCalls()).toEqual({});
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a lone --no-bootstrap-sudoers on a secret without a block is refused after the read and before the write", async () => {
    await expect(
      run([...rest, "secret", "allow", "secret://k", "--no-bootstrap-sudoers"]),
    ).rejects.toThrow("process.exit");
    const stderr = spies.stderr();
    expect(stderr).toMatch(/^Error: \[SCHEMA_VALIDATION_ERROR\] /);
    expect(stderr).toContain("ssh_bootstrap.host: ");
    expect(stderr).toContain("ssh_bootstrap.user: ");
    expect(stderr).toContain("ssh_bootstrap.host_keys: ");
    expect(stderr).toContain("ssh_bootstrap.install_keys: ");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(clientCalls()).toEqual({ getInjectionPolicy: [["secret://k"]] });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow under --url against an answer that holds no policy this client reads", () => {
  const RENDER_UNREADABLE =
    "the server's answer holds no render policy this client reads; the server may be of another version";
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { render: _omitted, ...withoutRender } = STORED_POLICY;

  it.each<[string, unknown]>([
    ["null", null],
    ["a policy without render", withoutRender],
  ])(
    "an answer of %s ends as secret render's unreadable answer, nothing written back",
    async (_answer, body) => {
      mockClient.getInjectionPolicy.mockResolvedValue(body);
      await expect(
        run([...rest, "secret", "allow", "secret://k", "--proxy", "--json"]),
      ).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [JSON.stringify({ error: "INTERNAL_ERROR", message: RENDER_UNREADABLE })],
      ]);
      expect(clientCalls()).toEqual({ getInjectionPolicy: [["secret://k"]] });
      expect(mockClient.setInjectionPolicy).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );
});

describe("secret connection under --url: each of the 10 input flags alone is a set", () => {
  const CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
  const KNOWN_HOST = "h ssh-ed25519 AAAA";
  let paths: Record<string, string>;

  beforeAll(() => {
    const caFile = join(dir, "ca.pem");
    const knownHostsFile = join(dir, "known_hosts");
    writeFileSync(caFile, CA);
    writeFileSync(knownHostsFile, `# pinned\n${KNOWN_HOST}\n`);
    paths = { "<ca>": caFile, "<known-hosts>": knownHostsFile };
  });

  it.each<{ flag: string; args: string[]; written: Record<string, unknown> }>([
    {
      flag: "--db-tls",
      args: ["--db-tls", "require"],
      written: { database: { tls_mode: "require" } },
    },
    {
      flag: "--db-ca-file",
      args: ["--db-ca-file", "<ca>"],
      written: { database: { tls_mode: "disable", ca_pem: CA } },
    },
    {
      flag: "--db-servername",
      args: ["--db-servername", "localhost"],
      written: { database: { tls_mode: "disable", servername: "localhost" } },
    },
    {
      flag: "--known-host",
      args: ["--known-host", KNOWN_HOST],
      written: { ...CONNECTION, ssh: { known_hosts: [KNOWN_HOST] } },
    },
    {
      flag: "--known-hosts-file",
      args: ["--known-hosts-file", "<known-hosts>"],
      written: { ...CONNECTION, ssh: { known_hosts: [KNOWN_HOST] } },
    },
    {
      flag: "--mail-no-tls",
      args: ["--mail-no-tls"],
      written: { ...CONNECTION, mail: { tls: false } },
    },
    {
      flag: "--mail-ca",
      args: ["--mail-ca", "<ca>"],
      written: { ...CONNECTION, mail: { tls: { ca: CA } } },
    },
    {
      flag: "--git-ca",
      args: ["--git-ca", "<ca>"],
      written: { ...CONNECTION, git: { ca_pem: CA } },
    },
    {
      flag: "--http-ca",
      args: ["--http-ca", "<ca>"],
      written: { ...CONNECTION, http: { ca_pem: CA } },
    },
  ])("$flag alone is a set, not a show", async ({ args, written }) => {
    await run([...rest, "secret", "connection", "secret://k", ...args.map((a) => paths[a] ?? a)]);
    expect(clientCalls()).toEqual({
      getConnectionConfig: [["secret://k"]],
      setConnectionConfig: [["secret://k", written]],
    });
    expect(spies.stdout()).toBe("");
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--clear alone is a set, not a show: the emptied config is refused, nothing written", async () => {
    await expect(run([...rest, "secret", "connection", "secret://k", "--clear"])).rejects.toThrow(
      "process.exit",
    );
    expect(clientCalls()).toEqual({ getConnectionConfig: [["secret://k"]] });
    expect(spies.stdout()).toBe("");
    expect(spies.stderr()).toBe(
      "Error: [SCHEMA_VALIDATION_ERROR] <root>: connection config must set at least one of database, ssh, mail, git or http",
    );
  });
});

describe("the flag refusals of agent permissions and policy grant under --url, as in-process", () => {
  const PERMISSIONS = ["agent", "permissions", "bot", "secret://k"];
  const GRANT = ["policy", "grant", "secret://k", "--principal-id", "bot"];
  const refusals: { command: string; label: string; argv: string[]; message: string }[] = [
    {
      command: "agent permissions",
      label: "--permissions with --clear",
      argv: [...PERMISSIONS, "--permissions", "use", "--clear", "--json"],
      message: "--permissions and --clear are mutually exclusive",
    },
    {
      command: "agent permissions",
      label: "neither --permissions nor --clear",
      argv: [...PERMISSIONS, "--json"],
      message: "one of --permissions or --clear is required (an empty cell is never written)",
    },
    {
      command: "agent permissions",
      label: "--expires with --clear",
      argv: [...PERMISSIONS, "--clear", "--expires", "5", "--json"],
      message: "--expires cannot be combined with --clear",
    },
    {
      command: "agent permissions",
      label: "an unknown permission",
      argv: [...PERMISSIONS, "--permissions", "bogus", "--json"],
      message: 'Invalid permission: "bogus". Valid: list, read, use, create, rotate, revoke, admin',
    },
    {
      command: "agent permissions",
      label: "the exclusion before the other checks",
      argv: [...PERMISSIONS, "--permissions", "bogus", "--clear", "--expires", "5", "--json"],
      message: "--permissions and --clear are mutually exclusive",
    },
    {
      command: "agent permissions",
      label: "an --expires past the latest time a date can hold",
      argv: [...PERMISSIONS, "--permissions", "use", "--expires", "144000000000", "--json"],
      message: "--expires reaches past the latest time a date can hold (275760-09-13)",
    },
    {
      command: "policy grant",
      label: "an unknown permission",
      argv: [...GRANT, "--principal-type", "agent", "--permissions", "bogus", "--json"],
      message: 'Invalid permission: "bogus". Valid: list, read, use, create, rotate, revoke, admin',
    },
    {
      command: "policy grant",
      label: "an invalid --principal-type",
      argv: [...GRANT, "--principal-type", "bogus", "--permissions", "use", "--json"],
      message: 'Invalid principal type: "bogus". Valid: agent, tool, project, user',
    },
    {
      command: "policy grant",
      label: "a bad permission before a bad type",
      argv: [...GRANT, "--principal-type", "bogus", "--permissions", "sudo", "--json"],
      message: 'Invalid permission: "sudo". Valid: list, read, use, create, rotate, revoke, admin',
    },
    {
      command: "policy grant",
      label: "an --expires past the latest time a date can hold",
      argv: [
        ...GRANT,
        "--principal-type",
        "agent",
        "--permissions",
        "use",
        "--expires",
        "144000000000",
        "--json",
      ],
      message: "--expires reaches past the latest time a date can hold (275760-09-13)",
    },
  ];

  it.each(refusals)(
    "$command refuses $label through the INVALID_INPUT envelope, the server never contacted",
    async ({ argv, message }) => {
      await expect(run([...rest, ...argv])).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [JSON.stringify({ error: "INVALID_INPUT", message })],
      ]);
      expect(clientCalls()).toEqual({});
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );
});

describe("the REST-mode refusals (the root preAction hook), before any prompt, vault or request", () => {
  const refusals: { label: string; args: () => string[]; line: string }[] = [
    {
      label: "--url without --token-file",
      args: () => ["--url", BASE, "secret", "list"],
      line: "Error: [INVALID_INPUT] --url requires --token-file <path> (the bearer token)",
    },
    {
      label: "--token-file without --url",
      args: () => ["--token-file", tokenFile, "secret", "list"],
      line: "Error: [INVALID_INPUT] --token-file before the command is the bearer of --url and requires it (server start's own --token-file goes after the command)",
    },
    {
      label: "--url with --vault-dir",
      args: () => [...rest, "--vault-dir", "/v", "secret", "list"],
      line: "Error: [INVALID_INPUT] --url and --vault-dir exclude each other: --url sends the command to a server, --vault-dir opens a local vault",
    },
    {
      label: "a --url with a blank in its path and a flag behind it",
      args: () => ["--url", `${BASE}/ --json`, "--token-file", tokenFile, "secret", "list"],
      line: "Error: [INVALID_INPUT] --url: white space or a control character in the URL is refused; give the server's base URL",
    },
    {
      label: "a --url with a line feed behind it",
      args: () => [`--url=${BASE}\n`, "--token-file", tokenFile, "secret", "list"],
      line: "Error: [INVALID_INPUT] --url: white space or a control character in the URL is refused; give the server's base URL",
    },
    {
      label: "a per-command --token under --url",
      args: () => [...rest, "secret", "list", "--token", "jwt-value"],
      line: "Error: [INVALID_INPUT] --token is the bearer under --url; pass it through --token-file",
    },
    {
      label: "an empty --token-file",
      args: () => ["--url", BASE, "--token-file", "", "secret", "list"],
      line: "Error: [INVALID_INPUT] --token-file: empty path",
    },
    {
      label: "a flag taken as the --token-file path",
      args: () => ["--url", BASE, "--token-file", "--json", "secret", "list"],
      line: "Error: [INVALID_INPUT] --token-file: a flag, not a path (give a path that starts with a dash as ./-name)",
    },
    {
      label: "a handle without secret://",
      args: () => [...rest, "secret", "get", "k"],
      line: "Error: [INVALID_HANDLE] Invalid handle: k",
    },
    {
      label: "--pq-key-exchange without --url",
      args: () => ["--pq-key-exchange", "secret", "set", "k"],
      line: "Error: [INVALID_INPUT] --pq-key-exchange before the command governs the connection to --url and requires it (a command's own --pq-key-exchange goes after the command)",
    },
    ...["--pq-key-exchange=x", "--pq-key-exchange=", "--pq-key-exchange=false"].flatMap((flag) => [
      {
        label: `${flag}, a value, under --url`,
        args: () => [...secureRest, flag, "secret", "set", "k"],
        line: "Error: [INVALID_INPUT] --pq-key-exchange takes no value",
      },
      {
        label: `${flag}, a value, without --url`,
        args: () => [flag, "secret", "set", "k"],
        line: "Error: [INVALID_INPUT] --pq-key-exchange takes no value",
      },
    ]),
    {
      label: "--pq-key-exchange with an http: --url",
      args: () => [...rest, "--pq-key-exchange", "secret", "set", "k"],
      line: OVER_HTTP,
    },
    {
      label: "--pq-key-exchange with an http: --url that holds a path, by its origin alone",
      args: () => ["--url", `${BASE}/prefix`, "--pq-key-exchange", "secret", "set", "k"],
      line: OVER_HTTP,
    },
  ];

  it.each(refusals)("refuses $label", async ({ args, line }) => {
    await expect(run(args())).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockResolveSecretValue).toHaveBeenCalledTimes(0);
  });

  it("refuses an ambient HARPOC_TOKEN under --url (the bearer comes from --token-file only)", async () => {
    process.env.HARPOC_TOKEN = "ambient.jwt";
    await expect(run([...rest, "secret", "list"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: [INVALID_INPUT] HARPOC_TOKEN is set: under --url the bearer is read from --token-file only (unset HARPOC_TOKEN)",
      ],
    ]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);
  });

  it("refuses a plain-HTTP --url off loopback through the --json envelope, the value unnamed", async () => {
    await expect(
      run([
        "--url",
        "http://vault.example.com:3000",
        "--token-file",
        tokenFile,
        "secret",
        "list",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "INVALID_INPUT",
          message: "--url must use HTTPS (plain HTTP is allowed for loopback only)",
        }),
      ],
    ]);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("refuses an unreadable --token-file with the reader's message, before the vault", async () => {
    const missing = join(dir, "missing.jwt");
    await expect(run(["--url", BASE, "--token-file", missing, "secret", "list"])).rejects.toThrow(
      "process.exit",
    );
    expect(readLaunchTokenFile).toHaveBeenCalledWith(missing);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        expect.stringMatching(
          /^Error: \[INVALID_INPUT\] Cannot read --token-file .*missing\.jwt \(ENOENT\)$/,
        ),
      ],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a --url without its value is Commander's missing-argument error", async () => {
    await expect(run(["--url"])).rejects.toMatchObject({
      code: "commander.optionMissingArgument",
      message: "error: option '--url <base>' argument missing",
    });
  });
});

describe("REST_MODE_UNSUPPORTED: the commands without a REST mode", () => {
  const unsupported: { args: string[]; message: string; json: boolean }[] = [
    { args: ["init"], message: "init has no REST mode; run it on the vault host", json: false },
    { args: ["unlock"], message: "unlock has no REST mode; run it on the vault host", json: false },
    {
      args: ["backup", "copy.db"],
      message: "backup has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["backup", "copy.db", "--json"],
      message: "backup has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["server", "start", "--rest"],
      message: "server start has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["audit", "anchor", "--json"],
      message: "audit anchor has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["audit", "verify", "--anchor", NO_ANCHOR_FILE, "--json"],
      message: "audit verify --anchor has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["audit", "--count", "--json"],
      message: "audit --count has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["audit", "--count"],
      message: "audit --count has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["auth", "token", "--agent", "bot", "--json"],
      message: "auth token has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["oauth", "connect", "gh", "--provider", "github", "--client-id", "x", "--json"],
      message: "oauth connect has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: [
        "cert",
        "issue",
        "c",
        "--domains",
        "a.example.com",
        "--email",
        "a@example.com",
        "--json",
      ],
      message: "cert issue has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["policy", "list", "--json"],
      message: "policy list without a handle has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["cert", "renew", "secret://k", "--http-port", "8080"],
      message: "cert renew --http-port has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["cert", "renew", "secret://k", "--rekey", "--email", "a@example.com", "--json"],
      message: "cert renew --rekey has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["cert", "renew", "secret://k", "--rekey", "--http-port", "8080"],
      message: "cert renew --rekey has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: [
        "secret",
        "render",
        "approve",
        "secret://k",
        "--key",
        "secret://key",
        "--entry",
        "env",
        "--json",
      ],
      message: "secret render approve --key has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: [
        "secret",
        "render",
        "revoke",
        "secret://k",
        "--key",
        "secret://key",
        "--entry",
        "env",
        "--json",
      ],
      message: "secret render revoke --key has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["secret", "render", "list", "secret://k", "--key", "secret://key", "--json"],
      message: "secret render list --key has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["unlock-key", "enroll", "--out", "harpoc-unlock.key"],
      message: "unlock-key enroll has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["unlock-key", "revoke"],
      message: "unlock-key revoke has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["unlock-key", "status", "--json"],
      message: "unlock-key status has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["proxy", "ca", "init", "--name-constraints", "api.github.com", "--json"],
      message: "proxy ca init has no REST mode; run it on the vault host",
      json: true,
    },
    {
      args: ["proxy", "ca", "export"],
      message: "proxy ca export has no REST mode; run it on the vault host",
      json: false,
    },
    {
      args: ["proxy", "ca", "status", "--json"],
      message: "proxy ca status has no REST mode; run it on the vault host",
      json: true,
    },
  ];

  it.each(unsupported)("refuses $args", async ({ args, message, json }) => {
    await expect(run([...rest, ...args])).rejects.toThrow("process.exit");
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        json
          ? JSON.stringify({ error: "REST_MODE_UNSUPPORTED", message })
          : `Error: [REST_MODE_UNSUPPORTED] ${message}`,
      ],
    ]);
    expect(clientCalls()).toEqual({});
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockPromptPassword).toHaveBeenCalledTimes(0);
  });

  it("policy revoke under --url requires --secret (the route addresses the policy through it)", async () => {
    await expect(run([...rest, "policy", "revoke", "pol-1"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: [INVALID_INPUT] --secret <handle> is required under --url: the REST route addresses the policy through its secret.",
      ],
    ]);
    expect(clientCalls()).toEqual({});
  });
});

describe("the commands' own --url, --token-file and --pq-key-exchange after the command stay theirs", () => {
  const missingLaunchToken = (): string => join(dir, "no-launch-token");

  it("server start --mcp --token-file <file> reads the launch-token file itself (model A)", async () => {
    await expect(
      run(["server", "start", "--mcp", "--token-file", missingLaunchToken()]),
    ).rejects.toThrow("process.exit");
    expect(vi.mocked(readLaunchTokenFile).mock.calls).toEqual([[missingLaunchToken()]]);
    expect(spies.errorSpy.mock.calls[0]).toEqual([
      expect.stringMatching(/^Error: Cannot read --token-file .*no-launch-token \(ENOENT\)$/),
    ]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("secret use … --url <target> is the action's URL, run in-process", async () => {
    await run([
      "secret",
      "use",
      "secret://k",
      "--action",
      "http",
      "--url",
      "https://api.example.com/v1",
    ]);
    expect(mockEngine.useSecret.mock.calls).toEqual([["secret://k", HTTP_ACTION, undefined]]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);
  });

  it("secret allow … --url <pattern> is the allowlist entry, run in-process", async () => {
    await run(["secret", "allow", "secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, url_allowlist: ["https://api.example.com/*"] },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);
  });

  it("secret mcp-server … --url <endpoint> is the downstream endpoint, run in-process", async () => {
    await run([
      "secret",
      "mcp-server",
      "secret://k",
      "--name",
      "srv",
      "--transport",
      "http",
      "--url",
      "https://mcp.example.com/mcp",
    ]);
    expect(mockEngine.setMcpServerConfig.mock.calls).toEqual([
      ["secret://k", MCP_PARSED, undefined],
    ]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);
  });

  it("secret allow … --pq-key-exchange is the policy's field, in-process and under --url, and no requirement of the client", async () => {
    await run(["secret", "allow", "secret://k", "--pq-key-exchange"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, pq_key_exchange: true },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
    expect(MockRestClient).toHaveBeenCalledTimes(0);

    await run([...rest, "secret", "allow", "secret://k", "--pq-key-exchange"]);
    expect(MockRestClient.mock.calls).toEqual([[CONSTRUCTED]]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, pq_key_exchange: true },
        { acknowledge_interpreters: false },
      ],
    ]);
  });

  it("--pq-key-exchange before secret allow is the client's and leaves the policy's field to the command's own flag", async () => {
    mockClient.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, pq_key_exchange: true });
    await run([
      ...secureRest,
      ...["--pq-key-exchange", "secret", "allow", "secret://k", "--no-pq-key-exchange"],
    ]);
    expect(MockRestClient.mock.calls).toEqual([
      [{ baseUrl: `${SECURE_BASE}/`, token: TOKEN, pqKeyExchange: true }],
    ]);
    expect(mockClient.setInjectionPolicy.mock.calls).toEqual([
      ["secret://k", STORED_POLICY, { acknowledge_interpreters: false }],
    ]);
  });

  it("a --url after a command that has none is Commander's unknown option", async () => {
    const written: string[] = [];
    const errWrite = vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      written.push(String(chunk));
      return true;
    });
    try {
      await expect(run(["secret", "list", "--url", BASE])).rejects.toThrow("process.exit");
    } finally {
      errWrite.mockRestore();
    }
    expect(written).toEqual(["error: unknown option '--url'\n"]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });
});

describe("the REST mode's place in the command tree", () => {
  // Pure groups carry no action. Everything else is classified here: a command added later reds
  // this row until it is listed as REST-capable (with a REST_ROWS row) or unsupported.
  const GROUPS = [
    "agent",
    "auth",
    "cert",
    "oauth",
    "policy",
    "proxy",
    "proxy ca",
    "secret",
    "secret render",
    "server",
    "ssh-agent",
    "unlock-key",
  ];
  const REST_CAPABLE = [
    "agent activate",
    "agent deactivate",
    "agent delete",
    "agent list",
    "agent permissions",
    "agent register",
    "agent show",
    "agent update",
    "audit",
    "audit verify",
    "auth list",
    "auth revoke",
    "cert attach",
    "cert csr",
    "cert import",
    "cert renew",
    "cert status",
    "lock",
    "oauth providers",
    "oauth refresh",
    "oauth status",
    "policy grant",
    "policy list",
    "policy revoke",
    "proxy env",
    "secret allow",
    "secret connection",
    "secret delete",
    "secret get",
    "secret list",
    "secret mcp-server",
    "secret render approve",
    "secret render list",
    "secret render remove",
    "secret render revoke",
    "secret render set",
    "secret rotate",
    "secret set",
    "secret use",
    "ssh-agent status",
  ];
  const UNSUPPORTED = [
    "audit anchor",
    "auth token",
    "backup",
    "cert issue",
    "init",
    "oauth connect",
    "proxy ca export",
    "proxy ca init",
    "proxy ca status",
    "server start",
    "unlock",
    "unlock-key enroll",
    "unlock-key revoke",
    "unlock-key status",
  ];

  function paths(parent: Command, prefix: string[] = []): string[] {
    return parent.commands.flatMap((child) => {
      const path = [...prefix, child.name()];
      return [path.join(" "), ...paths(child, path)];
    });
  }

  it("classifies every command the program registers", () => {
    expect(paths(buildProgram()).sort()).toEqual(
      [...GROUPS, ...REST_CAPABLE, ...UNSUPPORTED].sort(),
    );
  });

  it("no command declares an option under a key the root stores its three REST-mode options under", () => {
    const program = buildProgram();
    const lead = ["--url", BASE, "--token-file", tokenFile, "--pq-key-exchange"];
    expect(extractRestModeOptions(program, lead)).toEqual([]);
    const stored = Object.keys(program.opts());
    expect(stored).toHaveLength(3);
    const declared = (command: Command): string[] => [
      ...command.options.map((option) => option.attributeName()),
      ...command.commands.flatMap(declared),
    ];
    const taken = new Set(declared(program));
    expect(stored.filter((key) => taken.has(key))).toEqual([]);
  });

  it("every REST-capable command has a REST_ROWS row", () => {
    const rowOf = (path: string): RestRow | undefined =>
      REST_ROWS.find((row) => row.argv.slice(0, path.split(" ").length).join(" ") === path);
    expect(REST_CAPABLE.filter((path) => rowOf(path) === undefined)).toEqual([]);
  });

  it("names the three options in the root help", async () => {
    await expect(run(["--help"])).rejects.toMatchObject({ code: "commander.helpDisplayed" });
    const help = stdoutWrite.mock.calls.map((call) => String(call[0])).join("");
    expect(help).toContain("REST mode (all before the command):");
    expect(help).toContain("--url <base>");
    expect(help).toContain("--token-file <path>");
    expect(help).toContain("--pq-key-exchange");
  });
});
