import dns from "node:dns";
import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import http, { createServer as createHttpServer } from "node:http";
import type {
  ClientRequest,
  IncomingHttpHeaders,
  IncomingMessage,
  ServerResponse,
} from "node:http";
import https, { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer, Socket } from "node:net";
import type { AddressInfo } from "node:net";
import * as tls from "node:tls";
import {
  describe,
  it,
  expect,
  vi,
  beforeAll,
  beforeEach,
  afterAll,
  afterEach,
  onTestFinished,
} from "vitest";
import type { Mock, MockInstance } from "vitest";
import {
  ErrorCode,
  HARPOC_VERSION,
  REST_CONNECT_TIMEOUT_MS,
  VaultError,
  injectionPolicyInputSchema,
  recordOf,
} from "@harpoc/shared";
import type {
  ConnectionConfig,
  OAuthTokenStatus,
  RegisterAgentInput,
  SetAgentPermissionsInput,
  UseSecretAction,
} from "@harpoc/shared";
import {
  KEY_INFO_ANSWERS,
  allZero,
  answerLocalhost,
  copiesOf,
  expectAbsent,
  expectVaultError,
  httpsStandIn,
  startServerWithoutTls13,
  watchUnhandled,
} from "@harpoc/test-utils";
import type { HttpTransport, StoodInAnswer, StoodInRequest } from "@harpoc/test-utils";
import { RestClient } from "./rest-client.js";
import type { VaultClient } from "./client.js";

const useTransport = vi.hoisted(() => ({ current: undefined as HttpTransport | undefined }));
const httpsTransport = vi.hoisted(() => ({ current: undefined as HttpTransport | undefined }));

// Some rows hand a request over node:http a transport of their own; no public option can. A row
// that stands in for the resolver stubs `dns.lookup`, beneath the SDK's lookup of the name
// `localhost`, which judges what it answers.
vi.mock("node:http", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:http")>();
  const request: HttpTransport = (options, answer) =>
    useTransport.current === undefined
      ? actual.request(options, answer)
      : useTransport.current(options, answer);
  return { ...actual, request };
});

vi.mock("node:https", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:https")>();
  const request: HttpTransport = (options, answer) =>
    httpsTransport.current === undefined
      ? actual.request(options, answer)
      : httpsTransport.current(options, answer);
  return { ...actual, request };
});

/** An `https:` base URL's requests go over `node:https`, where `httpsSpy` answers but in the rows that dial. */
const BASE_URL = "https://localhost:3000";
/** An `http:` base URL's go over `node:http`, which the suite's mock reaches. */
const PLAIN_BASE_URL = "http://localhost:3000";
const TOKEN = "test-jwt-token";
const USER_AGENT = `harpoc-sdk/${HARPOC_VERSION}`;
const LF_TOKEN = "lf-bearer-first-half\nlf-bearer-second-half";
const EDGE_LF_TOKEN = "abc\n";
const INNER_LF_TOKEN = "a\nb";
const URL_PASSWORD = "base-url-password";
const MARKER = "zq-foreign-text-marker";
const VALUE_BYTES = new TextEncoder().encode("rest-client-value-copies");

const FULL_POLICY = {
  url_allowlist: [] as string[],
  command_allowlist: ["gh"],
  env_allowlist: [] as string[],
  host_allowlist: [] as string[],
  response_mode: "filtered" as const,
  response_header_allowlist: [] as string[],
  network_isolation: false,
  fs_isolation: false,
  smtp_recipient_allowlist: [] as string[],
  imap_read_only: false,
  strict_tree_exit: false,
  proxy: false,
  ssh_agent_socket: false,
  local_dirs: [] as string[],
  ssh_bootstrap: null,
  render: { entries: [], approvals: [] },
  kept_response_headers: [] as string[],
  proxy_path_prefix: null,
  pq_key_exchange: false,
};
// The public key lines of core's injection/__fixtures__/ssh-public-keys.ts (ssh-keygen 10.0p2).
const BOOTSTRAP_BLOCK = {
  host: "h1.example",
  port: 2222,
  user: "ubuntu",
  host_keys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx"],
  install_keys: [
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=",
  ],
  sudoers: true,
};
/** A render field with an entry and an approval: the client passes it through as it is. */
const RENDER = {
  entries: [
    {
      name: "env",
      host: "h1.example",
      port: 22,
      user: "deploy",
      path: "/srv/app/.env",
      host_keys: BOOTSTRAP_BLOCK.host_keys,
      template: "TOKEN={{secret://bot-token}}\n",
    },
  ],
  approvals: [
    {
      key: "0193b1c2-0000-7000-8000-000000000001",
      entry: "env",
      digest: "7c6a834469ef5a6c2a4b422775e89bf38a601de3f618e3615c684734ca914b66",
    },
  ],
};

const HANDLE = "secret://proj/k";
const ENCODED = "proj%2Fk";
const MCP_CONFIG = {
  server_name: "github-mcp",
  transport: "stdio" as const,
  protocol: "2025-11-25" as const,
  command: "node",
  args: ["server.js"],
  env_var: "GITHUB_TOKEN",
};
const CONNECTION_CONFIG = { database: { tls_mode: "require" as const } };
const HTTP_ACTION = {
  type: "http" as const,
  method: "GET" as const,
  url: "https://api.example.com",
  timeout_ms: 5000,
  injection: { type: "bearer" as const },
  follow_redirects: "none" as const,
};
// A valid action per v1.3 context, every
// schema default spelled out — the client sends what it is given, no more.
// Every host is a loopback literal; nothing connects.
const V13_ACTIONS: UseSecretAction[] = [
  {
    type: "smtp",
    host: "127.0.0.1",
    port: 2525,
    security: "starttls",
    from: "ops@example.com",
    to: ["dev@example.com"],
    cc: ["audit@example.com"],
    subject: "deploy report",
    text: "deploy finished",
  },
  {
    type: "imap",
    host: "127.0.0.1",
    port: 993,
    mailbox: "INBOX",
    operation: { kind: "fetch", uids: [7], parts: "envelope" },
  },
  {
    type: "websocket",
    url: "ws://127.0.0.1:8080/feed",
    injection: { type: "header", header_name: "X-Api-Key" },
    message: "ping",
  },
  {
    type: "sftp",
    host: "127.0.0.1",
    user: "deploy",
    port: 2222,
    operation: "download",
    remote_path: "/srv/app/report.txt",
    local_path: "/var/tmp/report.txt",
  },
  {
    type: "docker_registry",
    operation: "pull",
    image: "127.0.0.1:5000/team/app:1.0",
    timeout_ms: 300_000,
  },
];
// M6: the git operations fetch (with its refspecs) and ls-remote.
const GIT_FETCH_LS_REMOTE_ACTIONS: UseSecretAction[] = [
  {
    type: "git",
    operation: "fetch",
    repository: "https://127.0.0.1/team/repo.git",
    refspecs: ["+refs/heads/*", "refs/tags/v1"],
    args: ["--prune", "--depth=1", "--tags"],
    working_directory: "/var/tmp/git-work",
  },
  {
    type: "git",
    operation: "ls-remote",
    repository: "https://127.0.0.1/team/repo.git",
    args: ["--symref"],
  },
];
// The three connection-config groups the SDK
// had never sent, one config apiece (no group carries a schema default).
const CONFIG_GROUPS: { group: string; config: ConnectionConfig }[] = [
  {
    group: "mail",
    config: {
      mail: { tls: { ca: "-----BEGIN CERTIFICATE-----\nmail-ca\n-----END CERTIFICATE-----" } },
    },
  },
  {
    group: "git",
    config: { git: { ca_pem: "-----BEGIN CERTIFICATE-----\ngit-ca\n-----END CERTIFICATE-----" } },
  },
  {
    group: "http",
    config: { http: { ca_pem: "-----BEGIN CERTIFICATE-----\nhttp-ca\n-----END CERTIFICATE-----" } },
  },
];
const CERT_STATUS = {
  secret_id: "uuid-1",
  subject: "CN=web.example.com",
  issuer: "CN=Test CA",
  not_before: 1000,
  not_after: 2000,
  auto_renew: true,
  renewal_status: "ok",
};
const LEAF_PEM = "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----";
const CHAIN_PEM = "-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----";

type Args<K extends keyof RestClient> = RestClient[K] extends (...args: infer A) => unknown
  ? A
  : never;

interface MemberRow {
  method: keyof RestClient;
  invoke: (c: RestClient) => Promise<unknown>;
  verb: "GET" | "POST" | "PUT" | "DELETE";
  path: string;
  body: unknown;
  data: unknown;
  returns: unknown;
}

/** One `RestClient` member: its call, the request it must send, and what it unwraps. */
function member<K extends keyof RestClient>(
  method: K,
  args: Args<K>,
  verb: MemberRow["verb"],
  path: string,
  wire: { body?: unknown; data: unknown; returns?: unknown },
): MemberRow {
  return {
    method,
    invoke: (c) => (c[method] as (...a: Args<K>) => Promise<unknown>).apply(c, args),
    verb,
    path,
    body: wire.body,
    data: wire.data,
    returns: wire.returns,
  };
}

const EXPIRING_REPORT = {
  expiring: [],
  oauth_refresh_needed: [
    {
      handle: "secret://gh",
      name: "gh",
      project: null,
      provider: "github",
      access_token_expires_at: 1_000,
      has_refresh_token: true,
      refresh_status: "expiring_soon",
    },
  ],
  certificates_nearing_renewal: [],
};

const MEMBERS: MemberRow[] = [
  member("listSecrets", ["proj"], "GET", "/api/v1/secrets?project=proj", {
    data: [],
    returns: [],
  }),
  member("getSecretInfo", [HANDLE], "GET", `/api/v1/secrets/${ENCODED}`, {
    data: { handle: HANDLE, name: "k" },
    returns: { handle: HANDLE, name: "k" },
  }),
  member("getSecretValue", [HANDLE], "GET", `/api/v1/secrets/${ENCODED}/value`, {
    data: { value: Buffer.from([7, 8, 9]).toString("base64") },
    returns: new Uint8Array([7, 8, 9]),
  }),
  member(
    "createSecret",
    [{ name: "k", type: "api_key", value: new Uint8Array([1, 2, 3]) }],
    "POST",
    "/api/v1/secrets",
    {
      body: { name: "k", type: "api_key", value: Buffer.from([1, 2, 3]).toString("base64") },
      data: { handle: "secret://k", status: "created", message: "OK" },
      returns: { handle: "secret://k", status: "created", message: "OK" },
    },
  ),
  member(
    "rotateSecret",
    [HANDLE, new Uint8Array([4, 5, 6])],
    "POST",
    `/api/v1/secrets/${ENCODED}/rotate`,
    { body: { value: Buffer.from([4, 5, 6]).toString("base64") }, data: { rotated: true } },
  ),
  member("revokeSecret", [HANDLE], "DELETE", `/api/v1/secrets/${ENCODED}?confirm=true`, {
    data: { revoked: true },
    returns: {},
  }),
  member("useSecret", [HANDLE, HTTP_ACTION], "POST", `/api/v1/secrets/${ENCODED}/use`, {
    body: { action: HTTP_ACTION },
    data: { type: "http", status: 200, body: "ok" },
    returns: { type: "http", status: 200, body: "ok" },
  }),
  member(
    "setInjectionPolicy",
    [HANDLE, FULL_POLICY],
    "PUT",
    `/api/v1/secrets/${ENCODED}/injection-policy`,
    { body: { ...FULL_POLICY, acknowledge_interpreters: false }, data: { updated: true } },
  ),
  member("getInjectionPolicy", [HANDLE], "GET", `/api/v1/secrets/${ENCODED}/injection-policy`, {
    data: FULL_POLICY,
    returns: FULL_POLICY,
  }),
  member(
    "setMcpServerConfig",
    [HANDLE, MCP_CONFIG],
    "PUT",
    `/api/v1/secrets/${ENCODED}/mcp-server`,
    { body: MCP_CONFIG, data: { updated: true } },
  ),
  member("getMcpServerConfig", [HANDLE], "GET", `/api/v1/secrets/${ENCODED}/mcp-server`, {
    data: MCP_CONFIG,
    returns: MCP_CONFIG,
  }),
  member("deleteMcpServerConfig", [HANDLE], "DELETE", `/api/v1/secrets/${ENCODED}/mcp-server`, {
    data: { deleted: true },
    returns: true,
  }),
  member(
    "setConnectionConfig",
    [HANDLE, CONNECTION_CONFIG],
    "PUT",
    `/api/v1/secrets/${ENCODED}/connection-config`,
    { body: CONNECTION_CONFIG, data: { updated: true } },
  ),
  member("getConnectionConfig", [HANDLE], "GET", `/api/v1/secrets/${ENCODED}/connection-config`, {
    data: CONNECTION_CONFIG,
    returns: CONNECTION_CONFIG,
  }),
  member(
    "deleteConnectionConfig",
    [HANDLE],
    "DELETE",
    `/api/v1/secrets/${ENCODED}/connection-config`,
    { data: { deleted: true }, returns: true },
  ),
  member(
    "grantPolicy",
    [HANDLE, { principal_type: "agent", principal_id: "a1", permissions: ["read"] }],
    "POST",
    `/api/v1/secrets/${ENCODED}/policies`,
    {
      body: { principal_type: "agent", principal_id: "a1", permissions: ["read"] },
      data: { id: "p1" },
      returns: { id: "p1" },
    },
  ),
  member("revokePolicy", [HANDLE, "p1"], "DELETE", `/api/v1/secrets/${ENCODED}/policies/p1`, {
    data: { revoked: true },
  }),
  member("listPolicies", [HANDLE], "GET", `/api/v1/secrets/${ENCODED}/policies`, {
    data: [],
    returns: [],
  }),
  member(
    "queryAudit",
    [
      {
        secretId: "uuid-1",
        eventType: "secret.read",
        limit: 10,
        success: false,
        principalType: "agent",
        principalId: "a1",
      },
    ],
    "GET",
    "/api/v1/audit?secret_id=uuid-1&event_type=secret.read&limit=10&success=false&principal_type=agent&principal_id=a1",
    { data: [], returns: [] },
  ),
  member("verifyAuditChain", [], "POST", "/api/v1/audit/verify", {
    data: { valid: true, checked: 12, first_broken_id: null, tail: { last_id: 12 } },
    returns: { valid: true, checked: 12, firstBrokenId: null },
  }),
  member("registerAgent", [{ name: "deploy-bot", description: "d" }], "POST", "/api/v1/agents", {
    body: { name: "deploy-bot", description: "d" },
    data: { id: "agent-1", name: "deploy-bot" },
    returns: { id: "agent-1", name: "deploy-bot" },
  }),
  member("listAgents", ["all"], "GET", "/api/v1/agents?status=all", { data: [], returns: [] }),
  member("getAgent", ["deploy-bot"], "GET", "/api/v1/agents/deploy-bot", {
    data: { id: "agent-1", name: "deploy-bot" },
    returns: { id: "agent-1", name: "deploy-bot" },
  }),
  member(
    "updateAgent",
    ["deploy-bot", { description: "updated" }],
    "PUT",
    "/api/v1/agents/deploy-bot",
    {
      body: { description: "updated" },
      data: { id: "agent-1", name: "deploy-bot", description: "updated" },
      returns: { id: "agent-1", name: "deploy-bot", description: "updated" },
    },
  ),
  member("deactivateAgent", ["deploy-bot"], "POST", "/api/v1/agents/deploy-bot/deactivate", {
    data: { revoked_tokens: 2 },
    returns: { revoked_tokens: 2 },
  }),
  member("activateAgent", ["deploy-bot"], "POST", "/api/v1/agents/deploy-bot/activate", {
    data: { id: "agent-1", name: "deploy-bot" },
    returns: { id: "agent-1", name: "deploy-bot" },
  }),
  member("deleteAgent", ["deploy-bot"], "DELETE", "/api/v1/agents/deploy-bot", {
    data: { revoked_tokens: 1, removed_grants: 3 },
    returns: { revoked_tokens: 1, removed_grants: 3 },
  }),
  member("listAgentPolicies", ["deploy-bot"], "GET", "/api/v1/agents/deploy-bot/policies", {
    data: [],
    returns: [],
  }),
  member(
    "setAgentPermissions",
    ["deploy-bot", HANDLE, { permissions: ["read"] }],
    "PUT",
    `/api/v1/agents/deploy-bot/secrets/${ENCODED}/permissions`,
    {
      body: { permissions: ["read"] },
      data: { policy: null, gated_before: false, gated_after: false },
      returns: { policy: null, gated_before: false, gated_after: false },
    },
  ),
  member(
    "listTokens",
    [{ status: "all", agent: "deploy-bot" }],
    "GET",
    "/api/v1/tokens?status=all&agent=deploy-bot",
    { data: [], returns: [] },
  ),
  member("revokeToken", ["jti-1"], "DELETE", "/api/v1/tokens/jti-1", { data: { revoked: true } }),
  member("lockVault", [], "POST", "/api/v1/vault/lock", { data: { locked: true } }),
  member("getHealth", [], "GET", "/api/v1/health", {
    data: { state: "unlocked", version: "1.0.0" },
    returns: { state: "unlocked", version: "1.0.0" },
  }),
  member("getExpiringReport", [30], "GET", "/api/v1/health/expiring?days=30", {
    data: EXPIRING_REPORT,
    returns: EXPIRING_REPORT,
  }),
  member(
    "startOAuthFlow",
    [{ name: "gh", provider: "github", grant_type: "device_code", client_id: "cid" }],
    "POST",
    "/api/v1/oauth/authorize",
    {
      body: { name: "gh", provider: "github", grant_type: "device_code", client_id: "cid" },
      data: { handle: "secret://gh", status: "pending_authorization", user_code: "ABCD-1234" },
      returns: { handle: "secret://gh", status: "pending_authorization", user_code: "ABCD-1234" },
    },
  ),
  member("getOAuthStatus", [HANDLE], "GET", `/api/v1/oauth/${ENCODED}/status`, {
    data: { secret_id: "uuid-1", provider: "github", refresh_status: "ok" },
    returns: { secret_id: "uuid-1", provider: "github", refresh_status: "ok" },
  }),
  member("refreshOAuthToken", [HANDLE], "POST", `/api/v1/oauth/${ENCODED}/refresh`, {
    data: { refreshed: true, expires_at: 1234 },
    returns: 1234,
  }),
  member(
    "importCertificate",
    ["web", { private_key_pem: "key-pem", certificate_pem: "cert-pem" }],
    "POST",
    "/api/v1/certificates/import",
    {
      body: { name: "web", private_key_pem: "key-pem", certificate_pem: "cert-pem" },
      data: { handle: "secret://web", secret_id: "uuid-1" },
      returns: { handle: "secret://web", secretId: "uuid-1" },
    },
  ),
  member(
    "generateCsr",
    ["web", { subject: "web.example.com" }],
    "POST",
    "/api/v1/certificates/csr",
    {
      body: { name: "web", subject: "web.example.com" },
      data: { handle: "secret://web", csr_pem: "csr-pem" },
      returns: { handle: "secret://web", csrPem: "csr-pem" },
    },
  ),
  member(
    "attachCertificate",
    [HANDLE, { certificate_pem: LEAF_PEM, chain_pem: CHAIN_PEM }],
    "POST",
    `/api/v1/certificates/${ENCODED}/attach`,
    {
      body: { certificate_pem: LEAF_PEM, chain_pem: CHAIN_PEM },
      data: CERT_STATUS,
      returns: CERT_STATUS,
    },
  ),
  member("renewCertificate", [HANDLE], "POST", `/api/v1/certificates/${ENCODED}/renew`, {
    data: CERT_STATUS,
    returns: CERT_STATUS,
  }),
  member("getCertificateStatus", [HANDLE], "GET", `/api/v1/certificates/${ENCODED}/status`, {
    data: CERT_STATUS,
    returns: CERT_STATUS,
  }),
];

let client: RestClient;
let httpsSpy: Mock<(url: string, init: StoodInRequest) => StoodInAnswer>;

function mockHttpsAnswer(data: unknown, status = 200) {
  const ok = status >= 200 && status < 300;
  httpsSpy.mockReturnValueOnce({ status, payload: ok ? { data } : data });
}

const USE_PATH = `/api/v1/secrets/${ENCODED}/use`;
const USE_RESULT = { type: "http", status: 200, body: "ok" };
// Core's fixture CA: self-signed with SAN `IP:127.0.0.1`, so a loopback https server verifies
// under it once the default store trusts it (http-injector.tls.test.ts's idiom).
const CORE_CERTS = new URL("../../core/src/__fixtures__/certs/", import.meta.url);
const FIXTURE_CA_PEM = readFileSync(new URL("second-ca-cert.pem", CORE_CERTS), "utf8");
const FIXTURE_KEY_PEM = readFileSync(new URL("second-ca-key.pem", CORE_CERTS), "utf8");

interface SeenRequest {
  method: string | undefined;
  url: string | undefined;
  headers: IncomingHttpHeaders;
  body: string;
}

type Answer = (req: IncomingMessage, res: ServerResponse, seen: SeenRequest) => void;

interface Loopback {
  base: string;
  seen: SeenRequest[];
  sockets: Socket[];
  close: () => Promise<void>;
}

async function loopback(answer: Answer, scheme: "http" | "https" = "http"): Promise<Loopback> {
  const seen: SeenRequest[] = [];
  const sockets: Socket[] = [];
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => {
      body += chunk;
    });
    req.on("end", () => {
      const request = { method: req.method, url: req.url, headers: req.headers, body };
      seen.push(request);
      answer(req, res, request);
    });
  };
  const server =
    scheme === "https"
      ? createHttpsServer({ cert: FIXTURE_CA_PEM, key: FIXTURE_KEY_PEM }, handler)
      : createHttpServer(handler);
  server.on("connection", (socket: Socket) => {
    sockets.push(socket);
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  return {
    base: `${scheme}://127.0.0.1:${String(port)}`,
    seen,
    sockets,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

function answerJson(status: number, payload: unknown): Answer {
  return (_req, res) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(payload));
  };
}

const SILENT: Answer = () => undefined;

async function rawLoopback(answer: (socket: Socket) => void): Promise<Omit<Loopback, "seen">> {
  const sockets: Socket[] = [];
  const server = createTcpServer((socket) => {
    sockets.push(socket);
    socket.on("error", () => undefined);
    socket.setEncoding("latin1");
    let received = "";
    let answered = false;
    socket.on("data", (chunk: string) => {
      received += chunk;
      const head = received.indexOf("\r\n\r\n");
      const length = /\r\ncontent-length: (\d+)\r\n/i.exec(received)?.[1];
      if (answered || head === -1 || length === undefined) return;
      if (received.length < head + 4 + Number(length)) return;
      answered = true;
      answer(socket);
    });
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  return {
    base: `http://127.0.0.1:${String(port)}`,
    sockets,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

/**
 * Trusts the fixture CA until the row is over. vitest leaves a row that timed out running, so a list
 * put back in the row's own `finally` would change under whichever row runs then.
 */
function trustFixtureCa(): void {
  const saved = tls.getCACertificates("default");
  tls.setDefaultCACertificates([...saved, FIXTURE_CA_PEM]);
  onTestFinished(() => {
    tls.setDefaultCACertificates(saved);
  });
}

/** A loopback base URL's `https:` twin. */
function overHttps(base: string): string {
  return base.replace("http://", "https://");
}

function mayHaveRunText(base: string, code?: string): string {
  const named = code === undefined ? "" : ` (${code})`;
  return `The connection to the harpoc server at ${base} ended before its answer${named}; the server may have carried the request out, and the audit trail shows whether it did`;
}

function auditTrailText(base: string, code?: string): string {
  const named = code === undefined ? "" : ` (${code})`;
  return `The connection to the harpoc server at ${base} ended before its answer${named}; the server may have carried the use out, and the audit trail shows whether it did`;
}

async function closedPort(): Promise<number> {
  const server = createHttpServer();
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
  });
  return port;
}

async function thrownBy(call: () => Promise<unknown>): Promise<unknown> {
  let thrown: unknown;
  try {
    await call();
  } catch (err) {
    thrown = err;
  }
  return thrown;
}

/** Stubs `dns.lookup` with a lookup that never calls back; `lookedUp` settles once a request has asked it. */
function neverResolving(): { lookedUp: Promise<void>; lookup: MockInstance } {
  let asked: () => void = () => undefined;
  const lookedUp = new Promise<void>((resolve) => {
    asked = resolve;
  });
  const lookup = vi.spyOn(dns, "lookup").mockImplementation((() => {
    asked();
  }) as unknown as typeof dns.lookup);
  return { lookedUp, lookup: lookup as unknown as MockInstance };
}

/** Awaits a condition through real event-loop turns: under fake timers `vi.waitFor` would advance them. */
async function whenTrue(done: () => boolean): Promise<void> {
  const start = performance.now();
  while (!done()) {
    if (performance.now() - start > 5_000) throw new Error("the condition never held");
    await new Promise<void>((resolve) => {
      setImmediate(resolve);
    });
  }
}

/** `AbortSignal.timeout` on the faked `setTimeout`. */
function fakeDeadline(): MockInstance<typeof AbortSignal.timeout> {
  return vi.spyOn(AbortSignal, "timeout").mockImplementation((ms: number) => {
    const controller = new AbortController();
    setTimeout(() => {
      controller.abort(
        new DOMException("The operation was aborted due to timeout", "TimeoutError"),
      );
    }, ms);
    return controller.signal;
  });
}

/** A `request` that fails with an error of `code` before its connection is made. */
function unconnected(code: string): HttpTransport {
  return () => {
    const req = new EventEmitter();
    const fake = Object.assign(req, {
      setSocketKeepAlive: vi.fn(),
      destroy: vi.fn(),
      end: () => {
        setImmediate(() => {
          req.emit("error", Object.assign(new Error(MARKER), { code }));
        });
      },
    });
    return fake as unknown as ClientRequest;
  };
}

/**
 * node's own `request` with its `finish` event withheld and `writableFinished` held false, as where a
 * server's reset comes ahead of `finish`: that order comes by chance alone, so a row makes it.
 */
function withoutFinish(
  request: HttpTransport,
  made: string,
  met: (string | undefined)[],
): HttpTransport {
  return (options, answer) => {
    const req = request(options, answer);
    const emit = req.emit.bind(req) as (event: string, ...args: unknown[]) => boolean;
    req.on("socket", (socket) => {
      socket.once(made, () => met.push(made));
    });
    req.on("finish", () => met.push("finish"));
    req.on("error", (err: NodeJS.ErrnoException) => met.push(err.code));
    return Object.defineProperties(req, {
      emit: {
        value: (event: string, ...args: unknown[]) => event !== "finish" && emit(event, ...args),
      },
      writableFinished: { value: false },
    });
  };
}

beforeEach(() => {
  httpsSpy = vi.fn(() => {
    throw new Error("the row gave the stand-in no answer");
  });
  httpsTransport.current = httpsStandIn(httpsSpy);
  client = new RestClient({ baseUrl: BASE_URL, token: TOKEN });
});

afterEach(() => {
  httpsTransport.current = undefined;
  useTransport.current = undefined;
});

describe("RestClient", () => {
  describe("listSecrets", () => {
    it("sends GET /api/v1/secrets", async () => {
      mockHttpsAnswer([]);
      const result = await client.listSecrets();

      expect(result).toEqual([]);
      expect(httpsSpy).toHaveBeenCalledWith(
        `${BASE_URL}/api/v1/secrets`,
        expect.objectContaining({ method: "GET" }),
      );
    });

    it("includes project query param", async () => {
      mockHttpsAnswer([]);
      await client.listSecrets("myproj");

      expect(httpsSpy).toHaveBeenCalledWith(
        `${BASE_URL}/api/v1/secrets?project=myproj`,
        expect.anything(),
      );
    });
  });

  describe("getSecretInfo", () => {
    it("encodes project/name handles", async () => {
      mockHttpsAnswer({});
      await client.getSecretInfo("secret://proj/key");

      expect(httpsSpy).toHaveBeenCalledWith(
        `${BASE_URL}/api/v1/secrets/proj%2Fkey`,
        expect.anything(),
      );
    });
  });

  describe("getSecretValue", () => {
    it("returns Uint8Array from base64 response", async () => {
      const b64 = Buffer.from("secret-val").toString("base64");
      mockHttpsAnswer({ value: b64 });
      const result = await client.getSecretValue("secret://key");

      expect(Buffer.from(result).toString()).toBe("secret-val");
    });

    it("zeroes the buffer its base64 decode made once it has copied it; the value it returns is its own", async () => {
      const b64 = Buffer.from(VALUE_BYTES).toString("base64");
      mockHttpsAnswer({ value: b64 });
      const from = vi.spyOn(Buffer, "from");
      try {
        const result = await client.getSecretValue("secret://key");

        const decoded = (from.mock.calls as unknown[][]).flatMap((args, at) =>
          args[0] === b64 && args[1] === "base64"
            ? [from.mock.results[at]?.value as Uint8Array]
            : [],
        );
        expect(decoded.length).toBe(1);
        expect(decoded.map((bytes) => allZero(bytes))).toEqual([true]);
        expect(Buffer.from(result).equals(Buffer.from(VALUE_BYTES))).toBe(true);
      } finally {
        from.mockRestore();
      }
    });
  });

  describe("createSecret", () => {
    it("sends POST with body", async () => {
      const response = { handle: "secret://k", status: "created", message: "OK" };
      mockHttpsAnswer(response);

      const result = await client.createSecret({ name: "k", type: "api_key", expires_at: 123 });
      expect(result).toEqual(response);

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/secrets`);
      expect(call[1].method).toBe("POST");
      const body = JSON.parse(call[1].body as string);
      expect(body.name).toBe("k");
      expect(body.expires_at).toBe(123);
    });

    it("encodes value as base64", async () => {
      mockHttpsAnswer({});
      await client.createSecret({
        name: "k",
        type: "api_key",
        value: new Uint8Array([1, 2, 3]),
      });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.value).toBe(Buffer.from([1, 2, 3]).toString("base64"));
    });

    it("encodes the value from a copy it zeroes; the caller's bytes stay", async () => {
      mockHttpsAnswer({});
      const value = new Uint8Array(VALUE_BYTES);
      const from = vi.spyOn(Buffer, "from");
      try {
        await client.createSecret({ name: "k", type: "api_key", value });

        const calls = from.mock.calls as unknown[][];
        const copies = copiesOf(from, value).map(
          (call) => from.mock.results[calls.indexOf(call)]?.value as Uint8Array,
        );
        expect(copies.length).toBe(1);
        expect(copies.map((bytes) => allZero(bytes))).toEqual([true]);
        const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
        const body = JSON.parse(call[1].body as string);
        expect(body.value).toBe(Buffer.from(VALUE_BYTES).toString("base64"));
        expect(Buffer.from(value).equals(Buffer.from(VALUE_BYTES))).toBe(true);
      } finally {
        from.mockRestore();
      }
    });

    it("a value handed as an ArrayBuffer, against the type, is sent and left as it was", async () => {
      mockHttpsAnswer({});
      const value = new Uint8Array(VALUE_BYTES);

      await client.createSecret({
        name: "k",
        type: "api_key",
        value: value.buffer as unknown as Uint8Array,
      });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.value).toBe(Buffer.from(VALUE_BYTES).toString("base64"));
      expect(Buffer.from(value).equals(Buffer.from(VALUE_BYTES))).toBe(true);
    });
  });

  describe("rotateSecret", () => {
    it("encodes the value from a copy it zeroes; the caller's bytes stay", async () => {
      mockHttpsAnswer({ rotated: true });
      const value = new Uint8Array(VALUE_BYTES);
      const from = vi.spyOn(Buffer, "from");
      try {
        await client.rotateSecret(HANDLE, value);

        const calls = from.mock.calls as unknown[][];
        const copies = copiesOf(from, value).map(
          (call) => from.mock.results[calls.indexOf(call)]?.value as Uint8Array,
        );
        expect(copies.length).toBe(1);
        expect(copies.map((bytes) => allZero(bytes))).toEqual([true]);
        const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
        const body = JSON.parse(call[1].body as string);
        expect(body.value).toBe(Buffer.from(VALUE_BYTES).toString("base64"));
        expect(Buffer.from(value).equals(Buffer.from(VALUE_BYTES))).toBe(true);
      } finally {
        from.mockRestore();
      }
    });
  });

  describe("revokeSecret", () => {
    it("sends DELETE with confirm=true", async () => {
      mockHttpsAnswer({ revoked: true });
      await client.revokeSecret("secret://k");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k?confirm=true");
      expect(call[1].method).toBe("DELETE");
    });

    it("hands classical_revoked on as classicalRevoked", async () => {
      mockHttpsAnswer({ revoked: true, classical_revoked: true });

      expect(await client.revokeSecret("secret://harpoc-ca")).toStrictEqual({
        classicalRevoked: true,
      });
    });

    it.each([
      { what: "an answer without data", data: undefined },
      { what: "classical_revoked false", data: { revoked: true, classical_revoked: false } },
      { what: "a word for true", data: { revoked: true, classical_revoked: "true" } },
    ])("answers no member to $what", async ({ data }) => {
      mockHttpsAnswer(data);

      expect(await client.revokeSecret("secret://harpoc-ca")).toStrictEqual({});
    });
  });

  describe("useSecret", () => {
    let server: Loopback;
    let useClient: RestClient;

    beforeAll(async () => {
      server = await loopback((req, res, seen) => {
        answerJson(200, { data: { type: JSON.parse(seen.body).action.type } })(req, res, seen);
      });
    });

    afterAll(async () => {
      await server.close();
    });

    beforeEach(() => {
      server.seen.length = 0;
      useClient = new RestClient({ baseUrl: server.base, token: TOKEN });
    });

    it("posts a process action", async () => {
      await useClient.useSecret("secret://k", {
        type: "process",
        command: "gh",
        args: ["api"],
        env_var: "GH_TOKEN",
      });
      const body = JSON.parse((server.seen[0] as SeenRequest).body);
      expect(body.action.type).toBe("process");
      expect(body.action.command).toBe("gh");
    });

    it.each(V13_ACTIONS)("posts a $type action verbatim as the body's action", async (action) => {
      await useClient.useSecret(HANDLE, action);

      expect(server.seen).toHaveLength(1);
      const { url, method, body } = server.seen[0] as SeenRequest;
      expect(url).toBe(`/api/v1/secrets/${ENCODED}/use`);
      expect(method).toBe("POST");
      expect(JSON.parse(body)).toStrictEqual({ action });
    });

    it.each(GIT_FETCH_LS_REMOTE_ACTIONS)(
      "posts a git $operation action verbatim as the body's action",
      async (action) => {
        await useClient.useSecret(HANDLE, action);

        expect(server.seen).toHaveLength(1);
        const { url, method, body } = server.seen[0] as SeenRequest;
        expect(url).toBe(`/api/v1/secrets/${ENCODED}/use`);
        expect(method).toBe("POST");
        expect(JSON.parse(body)).toStrictEqual({ action });
      },
    );
  });

  describe("injection policy", () => {
    it("setInjectionPolicy sends PUT with the allowlists", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        url_allowlist: ["https://api.github.com/*"],
        command_allowlist: ["gh"],
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/injection-policy");
      expect(call[1].method).toBe("PUT");
      const body = JSON.parse(call[1].body as string);
      expect(body.command_allowlist).toEqual(["gh"]);
    });

    it("setInjectionPolicy forwards response_mode and response_header_allowlist", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        response_mode: "status_only",
        response_header_allowlist: ["Content-Type"],
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.response_mode).toBe("status_only");
      expect(body.response_header_allowlist).toEqual(["Content-Type"]);
    });

    it("setInjectionPolicy forwards network_isolation in the body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        network_isolation: true,
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.network_isolation).toBe(true);
    });

    it("setInjectionPolicy forwards fs_isolation in the body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        fs_isolation: true,
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.fs_isolation).toBe(true);
    });

    it("compile-time pin: setInjectionPolicy takes the whole policy — a partial is refused by the type", async () => {
      mockHttpsAnswer({ updated: true });
      // @ts-expect-error — InjectionPolicy requires every field
      await client.setInjectionPolicy("secret://k", { url_allowlist: [] });
      expect(httpsSpy).toHaveBeenCalledTimes(1);
    });

    it("setInjectionPolicy sends every policy field on every call — nothing is left for a server default", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", FULL_POLICY);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string) as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual(
        [...Object.keys(injectionPolicyInputSchema.shape), "acknowledge_interpreters"].sort(),
      );
    });

    it("setInjectionPolicy forwards the v1.3 mail fields", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        smtp_recipient_allowlist: ["*@corp.example"],
        imap_read_only: true,
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.smtp_recipient_allowlist).toEqual(["*@corp.example"]);
      expect(body.imap_read_only).toBe(true);
    });

    it("setInjectionPolicy forwards strict_tree_exit", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", { ...FULL_POLICY, strict_tree_exit: true });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string).strict_tree_exit).toBe(true);
    });

    it("setInjectionPolicy sends proxy in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", { ...FULL_POLICY, proxy: true });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string)).toStrictEqual({
        ...FULL_POLICY,
        proxy: true,
        acknowledge_interpreters: false,
      });
    });

    it("setInjectionPolicy sends ssh_agent_socket in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", { ...FULL_POLICY, ssh_agent_socket: true });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string)).toStrictEqual({
        ...FULL_POLICY,
        ssh_agent_socket: true,
        acknowledge_interpreters: false,
      });
    });

    it("setInjectionPolicy sends pq_key_exchange in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", { ...FULL_POLICY, pq_key_exchange: true });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string)).toStrictEqual({
        ...FULL_POLICY,
        pq_key_exchange: true,
        acknowledge_interpreters: false,
      });
    });

    it("setInjectionPolicy sends local_dirs in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        local_dirs: ["/srv/out", "C:\\data"],
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string)).toStrictEqual({
        ...FULL_POLICY,
        local_dirs: ["/srv/out", "C:\\data"],
        acknowledge_interpreters: false,
      });
    });

    it("setInjectionPolicy sends ssh_bootstrap in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        ssh_bootstrap: BOOTSTRAP_BLOCK,
      });
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", FULL_POLICY);
      const [withBlock, without] = httpsSpy.mock.calls.map(
        (call) =>
          JSON.parse((call as [string, StoodInRequest])[1].body as string) as Record<
            string,
            unknown
          >,
      );
      expect(withBlock).toStrictEqual({
        ...FULL_POLICY,
        ssh_bootstrap: BOOTSTRAP_BLOCK,
        acknowledge_interpreters: false,
      });
      expect((without as Record<string, unknown>)["ssh_bootstrap"]).toBeNull();
    });

    it("setInjectionPolicy sends render in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", { ...FULL_POLICY, render: RENDER });
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", FULL_POLICY);
      const [withRender, without] = httpsSpy.mock.calls.map(
        (call) =>
          JSON.parse((call as [string, StoodInRequest])[1].body as string) as Record<
            string,
            unknown
          >,
      );
      expect(withRender).toStrictEqual({
        ...FULL_POLICY,
        render: RENDER,
        acknowledge_interpreters: false,
      });
      expect((without as Record<string, unknown>)["render"]).toStrictEqual({
        entries: [],
        approvals: [],
      });
    });

    it("setInjectionPolicy sends kept_response_headers and proxy_path_prefix in the whole-policy body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", {
        ...FULL_POLICY,
        kept_response_headers: ["x-ratelimit-*", "x-request-id"],
        proxy_path_prefix: "bot",
      });
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", FULL_POLICY);
      const [withBoth, without] = httpsSpy.mock.calls.map(
        (call) =>
          JSON.parse((call as [string, StoodInRequest])[1].body as string) as Record<
            string,
            unknown
          >,
      );
      expect(withBoth).toStrictEqual({
        ...FULL_POLICY,
        kept_response_headers: ["x-ratelimit-*", "x-request-id"],
        proxy_path_prefix: "bot",
        acknowledge_interpreters: false,
      });
      expect((without as Record<string, unknown>)["kept_response_headers"]).toStrictEqual([]);
      expect((without as Record<string, unknown>)["proxy_path_prefix"]).toBeNull();
    });

    it("setInjectionPolicy serializes every injectionPolicyInputSchema key when supplied (drift pin)", async () => {
      mockHttpsAnswer({ updated: true });
      const full = {
        url_allowlist: ["https://a.example/*"],
        command_allowlist: ["gh"],
        env_allowlist: ["CI"],
        host_allowlist: ["db.example:5432"],
        response_mode: "full" as const,
        response_header_allowlist: ["x-request-id"],
        network_isolation: true,
        fs_isolation: true,
        smtp_recipient_allowlist: ["*@corp.example"],
        imap_read_only: true,
        strict_tree_exit: false,
        proxy: true,
        ssh_agent_socket: true,
        local_dirs: ["/srv/out"],
        ssh_bootstrap: BOOTSTRAP_BLOCK,
        render: RENDER,
        kept_response_headers: ["x-ratelimit-*"],
        proxy_path_prefix: "bot",
        pq_key_exchange: true,
      };
      await client.setInjectionPolicy("secret://k", full);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string) as Record<string, unknown>;
      for (const key of Object.keys(injectionPolicyInputSchema.shape)) {
        expect(body, key).toHaveProperty(key);
      }
    });

    it("setInjectionPolicy defaults acknowledge_interpreters to false in the body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy("secret://k", FULL_POLICY);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.acknowledge_interpreters).toBe(false);
    });

    it("setInjectionPolicy carries the interpreter acknowledgement in the body", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setInjectionPolicy(
        "secret://k",
        { ...FULL_POLICY, command_allowlist: ["python"] },
        { acknowledge_interpreters: true },
      );
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string);
      expect(body.acknowledge_interpreters).toBe(true);
    });

    it("setMcpServerConfig sends PUT with the config", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setMcpServerConfig("secret://k", {
        server_name: "github-mcp",
        transport: "stdio",
        protocol: "2025-11-25",
        command: "node",
        args: ["server.js"],
        env_var: "GITHUB_TOKEN",
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/mcp-server");
      expect(call[1].method).toBe("PUT");
      const body = JSON.parse(call[1].body as string);
      expect(body.server_name).toBe("github-mcp");
      expect(body.env_var).toBe("GITHUB_TOKEN");
    });

    it("setMcpServerConfig sends the pinned protocol revision as given", async () => {
      mockHttpsAnswer({ updated: true });
      await client.setMcpServerConfig("secret://k", {
        server_name: "remote",
        transport: "http",
        protocol: "2026-07-28",
        url: "https://mcp.example.com/mcp",
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/mcp-server");
      expect(call[1].method).toBe("PUT");
      const body = JSON.parse(call[1].body as string);
      expect(body.protocol).toBe("2026-07-28");
    });

    it("getMcpServerConfig sends GET and maps null to undefined", async () => {
      mockHttpsAnswer(null);
      const config = await client.getMcpServerConfig("secret://k");
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/mcp-server");
      expect(config).toBeUndefined();
    });

    it("getConnectionConfig sends GET and maps null to undefined", async () => {
      mockHttpsAnswer(null);
      const config = await client.getConnectionConfig("secret://k");
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/connection-config");
      expect(config).toBeUndefined();
    });

    it.each(CONFIG_GROUPS)(
      "setConnectionConfig sends the $group group verbatim as the PUT body",
      async ({ config }) => {
        mockHttpsAnswer({ updated: true });
        await client.setConnectionConfig(HANDLE, config);

        expect(httpsSpy).toHaveBeenCalledTimes(1);
        const [url, init] = httpsSpy.mock.calls[0] as [string, StoodInRequest];
        expect(url).toBe(`${BASE_URL}/api/v1/secrets/${ENCODED}/connection-config`);
        expect(init.method).toBe("PUT");
        expect(JSON.parse(init.body as string)).toStrictEqual(config);
      },
    );
  });

  describe("policies", () => {
    it("revokePolicy sends DELETE", async () => {
      mockHttpsAnswer({ revoked: true });
      await client.revokePolicy("secret://k", "p1");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/policies/p1");
      expect(call[1].method).toBe("DELETE");
    });

    it("revokePolicy sends a policy id carrying reserved characters encoded", async () => {
      mockHttpsAnswer({ revoked: true });
      await client.revokePolicy("secret://k", "p/1?x");

      const [url, init] = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(url).toBe(`${BASE_URL}/api/v1/secrets/k/policies/p%2F1%3Fx`);
      expect(init.method).toBe("DELETE");
    });

    it("listPolicies sends GET", async () => {
      mockHttpsAnswer([]);
      await client.listPolicies("secret://k");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("/api/v1/secrets/k/policies");
      expect(call[1].method).toBe("GET");
    });
  });

  describe("queryAudit", () => {
    it("sends GET with query params", async () => {
      mockHttpsAnswer([]);
      await client.queryAudit({
        secretId: "uuid-1",
        eventType: "secret.read",
        limit: 10,
      });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toContain("secret_id=uuid-1");
      expect(call[0]).toContain("event_type=secret.read");
      expect(call[0]).toContain("limit=10");
    });

    it("sends GET without params when options omitted", async () => {
      mockHttpsAnswer([]);
      await client.queryAudit();

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/audit`);
    });

    it("sends since and until at 0: each is a filter, not an absent one", async () => {
      mockHttpsAnswer([]);
      await client.queryAudit({ since: 0, until: 0 });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/audit?since=0&until=0`);
    });

    it("forwards success, principalType and principalId", async () => {
      mockHttpsAnswer([]);
      await client.queryAudit({ success: false, principalType: "agent", principalId: "x" });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(
        `${BASE_URL}/api/v1/audit?success=false&principal_type=agent&principal_id=x`,
      );
    });

    it("sends no principal_id param for an empty-string principalId (server rejects empty)", async () => {
      mockHttpsAnswer([]);
      await client.queryAudit({ principalId: "" });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/audit`);
    });
  });

  describe("agent governance", () => {
    it("registerAgent sends POST /api/v1/agents", async () => {
      mockHttpsAnswer({ id: "agent-1", name: "deploy-bot" }, 201);
      const input = { name: "deploy-bot", description: "d" };
      await client.registerAgent(input);

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents`);
      expect(call[1].method).toBe("POST");
      expect(JSON.parse(call[1].body as string)).toEqual(input);
    });

    it("listAgents sends GET /api/v1/agents without params when status omitted", async () => {
      mockHttpsAnswer([]);
      await client.listAgents();

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents`);
      expect(call[1].method).toBe("GET");
    });

    it("listAgents sends GET /api/v1/agents?status=", async () => {
      mockHttpsAnswer([]);
      await client.listAgents("all");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents?status=all`);
    });

    it("getAgent sends GET /api/v1/agents/:name", async () => {
      mockHttpsAnswer({ id: "agent-1", name: "deploy-bot" });
      await client.getAgent("deploy-bot");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot`);
      expect(call[1].method).toBe("GET");
    });

    it("getAgent encodeURIComponent's the name", async () => {
      mockHttpsAnswer({ id: "agent-1", name: "a b" });
      await client.getAgent("a b");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/${encodeURIComponent("a b")}`);
    });

    it("updateAgent sends PUT /api/v1/agents/:name with the body", async () => {
      mockHttpsAnswer({ id: "agent-1", name: "deploy-bot", description: "updated" });
      const input = { description: "updated" };
      await client.updateAgent("deploy-bot", input);

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot`);
      expect(call[1].method).toBe("PUT");
      expect(JSON.parse(call[1].body as string)).toEqual(input);
    });

    it("deactivateAgent sends a bodyless POST", async () => {
      mockHttpsAnswer({ revoked_tokens: 2 });
      const result = await client.deactivateAgent("deploy-bot");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot/deactivate`);
      expect(call[1].method).toBe("POST");
      expect(call[1].body).toBeUndefined();
      expect(result).toEqual({ revoked_tokens: 2 });
    });

    it("activateAgent sends a bodyless POST", async () => {
      mockHttpsAnswer({ id: "agent-1", name: "deploy-bot" });
      await client.activateAgent("deploy-bot");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot/activate`);
      expect(call[1].method).toBe("POST");
      expect(call[1].body).toBeUndefined();
    });

    it("deleteAgent sends DELETE /api/v1/agents/:name", async () => {
      mockHttpsAnswer({ revoked_tokens: 1, removed_grants: 3 });
      const result = await client.deleteAgent("deploy-bot");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot`);
      expect(call[1].method).toBe("DELETE");
      expect(result).toEqual({ revoked_tokens: 1, removed_grants: 3 });
    });

    it("listAgentPolicies sends GET /api/v1/agents/:name/policies", async () => {
      mockHttpsAnswer([]);
      await client.listAgentPolicies("deploy-bot");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot/policies`);
      expect(call[1].method).toBe("GET");
    });

    it("setAgentPermissions sends PUT to the encoded handle path with the body", async () => {
      mockHttpsAnswer({ policy: null, gated_before: false, gated_after: false });
      const input: SetAgentPermissionsInput = { permissions: ["read"] };
      await client.setAgentPermissions("deploy-bot", "secret://proj/key", input);

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(
        `${BASE_URL}/api/v1/agents/deploy-bot/secrets/${encodeURIComponent("proj/key")}/permissions`,
      );
      expect(call[1].method).toBe("PUT");
      expect(JSON.parse(call[1].body as string)).toEqual(input);
    });

    it("setAgentPermissions strips the secret:// prefix via encodeHandle", async () => {
      mockHttpsAnswer({ policy: null, gated_before: false, gated_after: false });
      await client.setAgentPermissions("deploy-bot", "secret://key", { permissions: [] });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/agents/deploy-bot/secrets/key/permissions`);
    });
  });

  describe("issued tokens", () => {
    it("listTokens sends GET /api/v1/tokens without params when omitted", async () => {
      mockHttpsAnswer([]);
      await client.listTokens();

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/tokens`);
      expect(call[1].method).toBe("GET");
    });

    it("listTokens encodes the agent and status query params", async () => {
      mockHttpsAnswer([]);
      await client.listTokens({ agent: "a b", status: "all" });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const url = new URL(call[0]);
      expect(url.pathname).toBe("/api/v1/tokens");
      expect(url.searchParams.get("agent")).toBe("a b");
      expect(url.searchParams.get("status")).toBe("all");
    });

    it("sends no agent param for an empty-string agent (server rejects empty)", async () => {
      mockHttpsAnswer([]);
      await client.listTokens({ agent: "", status: "all" });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/tokens?status=all`);
    });

    it("revokeToken sends DELETE /api/v1/tokens/:jti", async () => {
      mockHttpsAnswer({ revoked: true });
      await client.revokeToken("jti-1");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/tokens/jti-1`);
      expect(call[1].method).toBe("DELETE");
    });

    it("revokeToken encodeURIComponent's the jti", async () => {
      mockHttpsAnswer({ revoked: true });
      await client.revokeToken("a/b");

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/tokens/${encodeURIComponent("a/b")}`);
    });
  });

  describe("vault lock", () => {
    it("lockVault posts to the lock route with the bearer and no body, through the VaultClient interface", async () => {
      mockHttpsAnswer({ locked: true });
      // Through the interface: the member's presence on VaultClient is pinned at compile time.
      const vaultClient: VaultClient = client;

      await expect(vaultClient.lockVault()).resolves.toBeUndefined();

      expect(httpsSpy).toHaveBeenCalledTimes(1);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/vault/lock`);
      expect(call[1].method).toBe("POST");
      expect(call[1].headers).toEqual({
        authorization: `Bearer ${TOKEN}`,
        "user-agent": USER_AGENT,
      });
      expect(call[1].body).toBeUndefined();
    });
  });

  describe("oauth", () => {
    it("startOAuthFlow posts the input verbatim to /api/v1/oauth/authorize", async () => {
      mockHttpsAnswer(
        {
          handle: "secret://gh",
          status: "authorized",
          message: "Client credentials flow completed for github",
        },
        201,
      );

      const input = {
        name: "gh",
        provider: "github" as const,
        grant_type: "client_credentials" as const,
        client_id: "cid",
        client_secret: "csec",
        token_endpoint_auth_method: "client_secret_basic" as const,
        scopes: ["repo"],
        project: "proj",
        pq_key_exchange: true,
      };
      const result = await client.startOAuthFlow(input);

      expect(result).toEqual({
        handle: "secret://gh",
        status: "authorized",
        message: "Client credentials flow completed for github",
      });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/oauth/authorize`);
      expect(call[1].method).toBe("POST");
      expect(JSON.parse(call[1].body as string)).toEqual(input);
    });

    it("startOAuthFlow returns the device-code fields the route sends", async () => {
      mockHttpsAnswer(
        {
          handle: "secret://gh",
          status: "pending_authorization",
          auth_url: "https://github.com/login/device",
          user_code: "ABCD-1234",
          message: "Please visit https://github.com/login/device and enter code: ABCD-1234",
        },
        201,
      );

      const result = await client.startOAuthFlow({
        name: "gh",
        provider: "github",
        grant_type: "device_code",
        client_id: "cid",
      });

      expect(result.status).toBe("pending_authorization");
      expect(result.user_code).toBe("ABCD-1234");
      expect(result.auth_url).toBe("https://github.com/login/device");
    });

    it("getOAuthStatus sends GET /api/v1/oauth/:handle/status", async () => {
      const status: OAuthTokenStatus = {
        secret_id: "uuid-1",
        provider: "github",
        has_access_token: true,
        access_token_expires_at: 4000,
        has_refresh_token: true,
        last_refreshed_at: 3000,
        refresh_status: "ok",
        token_endpoint_auth_method: "client_secret_post",
      };
      mockHttpsAnswer(status);

      const result = await client.getOAuthStatus("secret://gh");

      expect(result).toEqual(status);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/oauth/gh/status`);
      expect(call[1].method).toBe("GET");
    });

    it("refreshOAuthToken posts to the refresh route and returns expires_at", async () => {
      mockHttpsAnswer({ refreshed: true, expires_at: 1234 });

      const result = await client.refreshOAuthToken("secret://proj/gh");

      expect(result).toBe(1234);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/oauth/proj%2Fgh/refresh`);
      expect(call[1].method).toBe("POST");
    });

    it("refreshOAuthToken returns null when the route reports no expiry", async () => {
      mockHttpsAnswer({ refreshed: true, expires_at: null });
      expect(await client.refreshOAuthToken("secret://gh")).toBeNull();
    });
  });

  describe("certificates", () => {
    it("importCertificate posts { name, ...input } and maps secret_id to secretId", async () => {
      mockHttpsAnswer({ handle: "secret://web", secret_id: "uuid-1" }, 201);

      const result = await client.importCertificate("web", {
        private_key_pem: "-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nc\n-----END CERTIFICATE-----",
        chain_pem: "-----BEGIN CERTIFICATE-----\ni\n-----END CERTIFICATE-----",
        project: "proj",
        auto_renew: true,
        renew_before_days: 14,
      });

      expect(result).toEqual({ handle: "secret://web", secretId: "uuid-1" });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/certificates/import`);
      expect(call[1].method).toBe("POST");
      expect(JSON.parse(call[1].body as string)).toEqual({
        name: "web",
        private_key_pem: "-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nc\n-----END CERTIFICATE-----",
        chain_pem: "-----BEGIN CERTIFICATE-----\ni\n-----END CERTIFICATE-----",
        project: "proj",
        auto_renew: true,
        renew_before_days: 14,
      });
    });

    // auto_renew / renew_before_days carry schema defaults, so the caller may
    // omit them — and the client must not invent values the route would then
    // treat as a deliberate choice.
    it("importCertificate omits the defaulted fields the caller left out", async () => {
      mockHttpsAnswer({ handle: "secret://web", secret_id: "uuid-1" }, 201);

      await client.importCertificate("web", {
        private_key_pem: "-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nc\n-----END CERTIFICATE-----",
      });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const body = JSON.parse(call[1].body as string) as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual(["certificate_pem", "name", "private_key_pem"]);
      expect("auto_renew" in body).toBe(false);
      expect("renew_before_days" in body).toBe(false);
    });

    it("generateCsr posts { name, ...input } and maps csr_pem to csrPem", async () => {
      mockHttpsAnswer(
        { handle: "secret://web", csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nr\n" },
        201,
      );

      const result = await client.generateCsr("web", {
        subject: "web.example.com",
        sans: ["www.example.com"],
        algorithm: "rsa",
        bits: 4096,
        project: "proj",
      });

      expect(result).toEqual({
        handle: "secret://web",
        csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nr\n",
      });
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/certificates/csr`);
      expect(JSON.parse(call[1].body as string)).toEqual({
        name: "web",
        subject: "web.example.com",
        sans: ["www.example.com"],
        algorithm: "rsa",
        bits: 4096,
        project: "proj",
      });
    });

    it("generateCsr posts parameter_set as the caller named it", async () => {
      mockHttpsAnswer({ handle: "secret://web", csr_pem: "csr-pem" }, 201);

      await client.generateCsr("web", {
        subject: "web.example.com",
        algorithm: "ml-dsa",
        parameter_set: 87,
      });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string)).toEqual({
        name: "web",
        subject: "web.example.com",
        algorithm: "ml-dsa",
        parameter_set: 87,
      });
    });

    // The attach step of a `cert csr` secret —
    // the issued certificate and its chain posted to the attach route, the
    // route's status returned as the member's result.
    it("attachCertificate posts the certificate and chain to the attach route and returns the status", async () => {
      mockHttpsAnswer(CERT_STATUS);
      // Through the interface: the member's presence on VaultClient is pinned at compile time.
      const vaultClient: VaultClient = client;

      const result = await vaultClient.attachCertificate("secret://web", {
        certificate_pem: LEAF_PEM,
        chain_pem: CHAIN_PEM,
      });

      expect(result).toEqual(CERT_STATUS);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/certificates/web/attach`);
      expect(call[1].method).toBe("POST");
      expect(JSON.parse(call[1].body as string)).toStrictEqual({
        certificate_pem: LEAF_PEM,
        chain_pem: CHAIN_PEM,
      });
    });

    it("attachCertificate sends no chain_pem when the caller gives none", async () => {
      mockHttpsAnswer(CERT_STATUS);

      await client.attachCertificate("secret://web", { certificate_pem: LEAF_PEM });

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(JSON.parse(call[1].body as string)).toStrictEqual({ certificate_pem: LEAF_PEM });
    });

    it("renewCertificate posts to the renew route with no body", async () => {
      const status = {
        secret_id: "uuid-1",
        subject: "CN=web.example.com",
        issuer: "CN=Test CA",
        not_before: 1000,
        not_after: 2000,
        auto_renew: true,
        renewal_status: "ok",
      };
      mockHttpsAnswer(status);

      const result = await client.renewCertificate("secret://web");

      expect(result).toEqual(status);
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/certificates/web/renew`);
      expect(call[1].method).toBe("POST");
      expect(call[1].body).toBeUndefined();
      expect((call[1].headers as Record<string, string>)["content-type"]).toBeUndefined();
    });

    it("getCertificateStatus sends GET /api/v1/certificates/:handle/status", async () => {
      mockHttpsAnswer({ secret_id: "uuid-1", renewal_status: "expiring_soon" });

      const result = await client.getCertificateStatus("secret://web");

      expect(result.renewal_status).toBe("expiring_soon");
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/certificates/web/status`);
      expect(call[1].method).toBe("GET");
    });
  });

  describe("getExpiringReport", () => {
    it("sends no days query without a window — the route's 7-day default", async () => {
      mockHttpsAnswer(EXPIRING_REPORT);
      const viaInterface: VaultClient = client;

      await expect(viaInterface.getExpiringReport()).resolves.toEqual(EXPIRING_REPORT);
      const [url, init] = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(url).toBe(`${BASE_URL}/api/v1/health/expiring`);
      expect(init.method).toBe("GET");
      expect(init.body).toBeUndefined();
    });
  });

  describe("verifyAuditChain", () => {
    it("answers a broken chain as the route reports it, the tail dropped", async () => {
      mockHttpsAnswer({ valid: false, checked: 3, first_broken_id: 4, tail: { last_id: 4 } });

      await expect(client.verifyAuditChain()).resolves.toStrictEqual({
        valid: false,
        checked: 3,
        firstBrokenId: 4,
      });
    });
  });

  describe("error handling", () => {
    it("maps error responses to VaultError with correct code", async () => {
      mockHttpsAnswer({ error: ErrorCode.SECRET_NOT_FOUND, message: "Not found" }, 404);

      await expect(client.getSecretInfo("secret://missing")).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.SECRET_NOT_FOUND, message: "Not found" }),
      );
    });

    it("rotateSecret sends an empty value as an empty string and surfaces the route's 400", async () => {
      mockHttpsAnswer(
        {
          error: ErrorCode.SCHEMA_VALIDATION_ERROR,
          message: "value: Too small: expected string to have >=1 characters",
        },
        400,
      );

      await expect(client.rotateSecret(HANDLE, new Uint8Array(0))).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.SCHEMA_VALIDATION_ERROR }),
      );
      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      expect(call[0]).toBe(`${BASE_URL}/api/v1/secrets/${ENCODED}/rotate`);
      expect(call[1].body).toBe('{"value":""}');
    });

    it("maps 401 responses to VaultError", async () => {
      mockHttpsAnswer({ error: ErrorCode.TOKEN_EXPIRED, message: "Token expired" }, 401);

      await expect(client.listSecrets()).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.TOKEN_EXPIRED }),
      );
    });

    it("maps 503 responses to VaultError", async () => {
      mockHttpsAnswer({ error: ErrorCode.VAULT_LOCKED, message: "Vault is locked" }, 503);

      await expect(client.listSecrets()).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }),
      );
    });

    it("falls back to INTERNAL_ERROR when error field is missing", async () => {
      mockHttpsAnswer({ message: "Something broke" }, 500);

      await expect(client.listSecrets()).rejects.toThrow(
        expect.objectContaining({ code: ErrorCode.INTERNAL_ERROR }),
      );
    });

    it("sets Authorization header on all requests", async () => {
      mockHttpsAnswer([]);
      await client.listSecrets();

      const call = httpsSpy.mock.calls[0] as [string, StoodInRequest];
      const headers = call[1].headers as Record<string, string>;
      expect(headers.authorization).toBe(`Bearer ${TOKEN}`);
    });
  });

  describe("every member — verb, path, headers, body and unwrapped data", () => {
    it.each(MEMBERS)(
      "$method sends $verb $path on an http: base URL to the server itself",
      async ({ invoke, verb, path, body, data, returns }) => {
        const server = await loopback(answerJson(200, { data }));
        try {
          const result = await invoke(new RestClient({ baseUrl: server.base, token: TOKEN }));

          expect(result).toStrictEqual(returns);
          expect(server.seen).toHaveLength(1);
          const seen = server.seen[0] as SeenRequest;
          expect({ method: seen.method, url: seen.url }).toEqual({ method: verb, url: path });
          expect(seen.headers).toEqual({
            host: new URL(server.base).host,
            connection: "close",
            authorization: `Bearer ${TOKEN}`,
            "user-agent": USER_AGENT,
            ...(body === undefined
              ? verb === "POST" || verb === "PUT"
                ? { "content-length": "0" }
                : {}
              : {
                  "content-type": "application/json",
                  "content-length": String(Buffer.byteLength(seen.body)),
                }),
          });
          expect(body === undefined ? seen.body : JSON.parse(seen.body)).toEqual(body ?? "");
        } finally {
          await server.close();
        }
      },
    );

    it.each(MEMBERS)(
      "$method sends $verb $path on an https: base URL over node:https",
      async ({ invoke, verb, path, body, data, returns }) => {
        mockHttpsAnswer(data);
        const result = await invoke(client);

        expect(result).toStrictEqual(returns);
        expect(httpsSpy).toHaveBeenCalledTimes(1);
        const [url, init] = httpsSpy.mock.calls[0] as [string, StoodInRequest];
        expect(url).toBe(`${BASE_URL}${path}`);
        expect(init.method).toBe(verb);
        expect(init.headers).toEqual(
          body === undefined
            ? { authorization: `Bearer ${TOKEN}`, "user-agent": USER_AGENT }
            : {
                authorization: `Bearer ${TOKEN}`,
                "user-agent": USER_AGENT,
                "content-type": "application/json",
                "content-length": Buffer.byteLength(init.body as string),
              },
        );
        expect(init.body === undefined ? undefined : JSON.parse(init.body as string)).toEqual(body);
      },
    );

    it("the table holds one row for every RestClient member", () => {
      const members = Object.getOwnPropertyNames(RestClient.prototype).filter(
        (name) => !["constructor", "encodeHandle", "request", "send"].includes(name),
      );
      expect(MEMBERS.map((row) => row.method).sort()).toEqual(members.sort());
    });
  });
});

describe("request timeout", () => {
  it("aborts a request against a server that never responds, over node:http and over node:https", async () => {
    httpsTransport.current = undefined; // the real node:https against a real hung server

    const hung = await rawLoopback(() => undefined);
    try {
      for (const baseUrl of [hung.base, hung.base.replace("http://", "https://")]) {
        const slowClient = new RestClient({ baseUrl, token: "t", timeoutMs: 250 });
        await expect(slowClient.listSecrets()).rejects.toMatchObject({
          code: ErrorCode.INTERNAL_ERROR,
          message: "Request timed out after 250ms (GET /api/v1/secrets)",
        });
      }
    } finally {
      await hung.close();
    }
  });
});

describe("useSecret over node:http, and what leaves either transport", () => {
  it("an action that holds characters beyond ASCII reaches the server whole, its content-length the body's bytes", async () => {
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    const action: UseSecretAction = {
      type: "process",
      command: "gh",
      args: ["Grüße aus Zürich ✓"],
      env_var: "GH_TOKEN",
    };
    try {
      const served = new RestClient({ baseUrl: server.base, token: TOKEN });
      expect(await served.useSecret(HANDLE, action)).toEqual(USE_RESULT);
      const seen = server.seen[0] as SeenRequest;
      expect(seen.headers["content-length"]).toBe(
        String(Buffer.byteLength(JSON.stringify({ action }))),
      );
      expect(JSON.parse(seen.body)).toStrictEqual({ action });
    } finally {
      await server.close();
    }
  });

  it("useSecret's socket sends TCP keep-alive probes after 60 s of silence", async () => {
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    const keepAlive = vi.spyOn(Socket.prototype, "setKeepAlive");
    try {
      const kept = new RestClient({ baseUrl: server.base, token: TOKEN });
      expect(await kept.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
      expect(keepAlive.mock.calls).toEqual([[true, 60_000]]);
    } finally {
      keepAlive.mockRestore();
      await server.close();
    }
  });

  it("useSecret without timeoutMs has the use deadline, getSecretInfo 30 s", async () => {
    const server = await loopback(SILENT);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const timeout = fakeDeadline();
    try {
      const unbounded = new RestClient({ baseUrl: server.base, token: TOKEN });
      const info = thrownBy(() => unbounded.getSecretInfo(HANDLE));
      const use = thrownBy(() => unbounded.useSecret(HANDLE, HTTP_ACTION));
      let useSettled = false;
      void use.then(() => {
        useSettled = true;
      });
      await whenTrue(() => server.seen.length === 2);

      await vi.advanceTimersByTimeAsync(30_001);
      expect(await info).toMatchObject({
        code: ErrorCode.INTERNAL_ERROR,
        message: `Request timed out after 30000ms (GET /api/v1/secrets/${ENCODED})`,
      });
      expect(useSettled).toBe(false);

      await vi.advanceTimersByTimeAsync(1_860_000 - 30_001 - 1);
      expect(useSettled).toBe(false);

      await vi.advanceTimersByTimeAsync(1);
      expect(await use).toMatchObject({
        code: ErrorCode.INTERNAL_ERROR,
        message: `Request timed out after 1860000ms (POST ${USE_PATH})`,
      });
    } finally {
      timeout.mockRestore();
      vi.useRealTimers();
      await server.close();
    }
  });

  it("a timeoutMs the caller set governs useSecret", async () => {
    const server = await loopback(SILENT);
    try {
      const bounded = new RestClient({ baseUrl: server.base, token: TOKEN, timeoutMs: 50 });
      const err = await expectVaultError(
        () => bounded.useSecret(HANDLE, HTTP_ACTION),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe(`Request timed out after 50ms (POST ${USE_PATH})`);
    } finally {
      await server.close();
    }
  });

  it("a deadline that passes inside the answer's body reads the deadline text", async () => {
    const server = await loopback((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.write('{"data":');
    });
    const deadline = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(deadline.signal);
    try {
      const bounded = new RestClient({ baseUrl: server.base, token: TOKEN, timeoutMs: 400 });
      const use = thrownBy(() => bounded.useSecret(HANDLE, HTTP_ACTION));
      await vi.waitFor(() => {
        expect(server.seen).toHaveLength(1);
      });
      deadline.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError"));
      const err = await use;
      expect(err).toBeInstanceOf(VaultError);
      expect(err).toMatchObject({
        code: ErrorCode.INTERNAL_ERROR,
        message: `Request timed out after 400ms (POST ${USE_PATH})`,
      });
      expect(timeout.mock.calls).toEqual([[400]]);
      await vi.waitFor(() => {
        expect(server.sockets.map((socket) => socket.destroyed)).toEqual([true]);
      });
    } finally {
      timeout.mockRestore();
      await server.close();
    }
  });

  it("a refused connection names ECONNREFUSED from both transports", async () => {
    httpsTransport.current = undefined;
    const port = await closedPort();
    for (const base of [`http://127.0.0.1:${String(port)}`, `https://127.0.0.1:${String(port)}`]) {
      const refused = new RestClient({ baseUrl: base, token: TOKEN });
      for (const call of [
        () => refused.getSecretInfo(HANDLE),
        () => refused.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expect(err.message).toBe(`Cannot reach the harpoc server at ${base} (ECONNREFUSED)`);
        expect(recordOf(err)).toBeUndefined();
      }
    }
  });

  it("a failed name lookup names ENOTFOUND from both transports", async () => {
    httpsTransport.current = unconnected("ENOTFOUND");
    const resolver = answerLocalhost(Object.assign(new Error(MARKER), { code: "ENOTFOUND" }));
    const plain = new RestClient({ baseUrl: PLAIN_BASE_URL, token: TOKEN });
    try {
      for (const { call, base } of [
        { call: () => client.getSecretInfo(HANDLE), base: BASE_URL },
        { call: () => plain.getSecretInfo(HANDLE), base: PLAIN_BASE_URL },
        { call: () => plain.useSecret(HANDLE, HTTP_ACTION), base: PLAIN_BASE_URL },
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expectAbsent(err.message, MARKER);
        expect(err.message).toBe(`Cannot reach the harpoc server at ${base} (ENOTFOUND)`);
      }
    } finally {
      resolver.restore();
    }
  });

  it("a failed TLS handshake names its certificate code from both transports", async () => {
    httpsTransport.current = undefined;
    const server = await loopback(answerJson(200, { data: USE_RESULT }), "https");
    try {
      const untrusted = new RestClient({ baseUrl: server.base, token: TOKEN });
      for (const call of [
        () => untrusted.getSecretInfo(HANDLE),
        () => untrusted.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expect(err.message).toBe(
          `Cannot reach the harpoc server at ${server.base} (DEPTH_ZERO_SELF_SIGNED_CERT)`,
        );
      }
      expect(server.seen).toEqual([]);
    } finally {
      await server.close();
    }
  });

  it("a code off the closed lists is named by nothing, from both transports", async () => {
    const plain = new RestClient({ baseUrl: PLAIN_BASE_URL, token: TOKEN });
    for (const code of [MARKER, "ERR_SSL_PACKET_LENGTH_TOO_LONG"]) {
      httpsTransport.current = unconnected(code);
      useTransport.current = unconnected(code);
      for (const { call, base } of [
        { call: () => client.getSecretInfo(HANDLE), base: BASE_URL },
        { call: () => client.useSecret(HANDLE, HTTP_ACTION), base: BASE_URL },
        { call: () => plain.getSecretInfo(HANDLE), base: PLAIN_BASE_URL },
        { call: () => plain.useSecret(HANDLE, HTTP_ACTION), base: PLAIN_BASE_URL },
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expectAbsent(err.message, MARKER);
        expect(err.message).toBe(`Cannot reach the harpoc server at ${base}`);
      }
    }
  });

  it("a connection ended after the request reads the audit-trail text with the failure's code", async () => {
    const server = await loopback((req) => {
      req.socket.destroy();
    });
    try {
      const ended = new RestClient({ baseUrl: server.base, token: TOKEN });
      const err = await expectVaultError(
        () => ended.useSecret(HANDLE, HTTP_ACTION),
        ErrorCode.CONNECTION_REFUSED,
      );
      expect(err.message).toBe(auditTrailText(server.base, "ECONNRESET"));
      expect(recordOf(err)).toBeUndefined();
      expect(server.seen).toHaveLength(1);
    } finally {
      await server.close();
    }
  });

  it.each([
    { what: "a mutation", call: (c: RestClient) => c.rotateSecret(HANDLE, VALUE_BYTES) },
    { what: "a mutation without a body", call: (c: RestClient) => c.revokeSecret(HANDLE) },
    { what: "a read", call: (c: RestClient) => c.listSecrets() },
  ])(
    "$what whose connection ends once the server has read it says that the server may have carried it out and where that shows",
    async ({ call }) => {
      const server = await loopback((req) => {
        req.socket.destroy();
      });
      try {
        const ended = new RestClient({ baseUrl: server.base, token: TOKEN });
        const err = await expectVaultError(() => call(ended), ErrorCode.CONNECTION_REFUSED);
        expect(err.message).toBe(mayHaveRunText(server.base, "ECONNRESET"));
        expect(recordOf(err)).toBeUndefined();
        expect(server.seen).toHaveLength(1);
      } finally {
        await server.close();
      }
    },
  );

  it("getHealth, which the server writes no audit row for, stays unreachable where its connection ends once the server has read it", async () => {
    const server = await loopback((req) => {
      req.socket.destroy();
    });
    try {
      const ended = new RestClient({ baseUrl: server.base, token: TOKEN });
      const err = await expectVaultError(() => ended.getHealth(), ErrorCode.CONNECTION_REFUSED);
      expect(err.message).toBe(`Cannot reach the harpoc server at ${server.base} (ECONNRESET)`);
      expect(server.seen).toHaveLength(1);
    } finally {
      await server.close();
    }
  });

  it.each([
    { what: "a code of the closed lists names it", code: "ECONNRESET", named: "ECONNRESET" },
    { what: "a code off the lists names none", code: MARKER, named: undefined },
  ])(
    "a use whose request was written and whose connection then fails: $what, the failure's text in none (a fake transport)",
    async ({ code, named }) => {
      useTransport.current = () => {
        const req = new EventEmitter();
        const fake = Object.assign(req, {
          setSocketKeepAlive: vi.fn(),
          destroy: vi.fn(),
          end: () => {
            setImmediate(() => {
              const socket = new EventEmitter();
              req.emit("socket", socket);
              socket.emit("connect");
              req.emit("finish");
              req.emit("error", Object.assign(new Error(MARKER), { code }));
            });
          },
        });
        return fake as unknown as ClientRequest;
      };
      try {
        const plain = new RestClient({ baseUrl: PLAIN_BASE_URL, token: TOKEN });
        const err = await expectVaultError(
          () => plain.useSecret(HANDLE, HTTP_ACTION),
          ErrorCode.CONNECTION_REFUSED,
        );
        expectAbsent(err.message, MARKER);
        expect(err.message).toBe(auditTrailText(PLAIN_BASE_URL, named));
      } finally {
        useTransport.current = undefined;
      }
    },
  );

  it("a use or a mutation whose TLS handshake fails was never sent: the unreachable text, not the audit trail's", async () => {
    httpsTransport.current = undefined;
    const oldTls = await startServerWithoutTls13("TLSv1.1");
    const plain = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      for (const base of [`https://127.0.0.1:${String(oldTls.port)}`, overHttps(plain.base)]) {
        const unsent = new RestClient({ baseUrl: base, token: TOKEN });
        for (const call of [
          () => unsent.useSecret(HANDLE, HTTP_ACTION),
          () => unsent.rotateSecret(HANDLE, VALUE_BYTES),
        ]) {
          const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
          expect(err.message).toBe(`Cannot reach the harpoc server at ${base} (EPROTO)`);
        }
      }
      expect({ hellos: oldTls.hellos, seen: plain.seen }).toEqual({ hellos: 2, seen: [] });
    } finally {
      await oldTls.close();
      await plain.close();
    }
  });

  it.each([
    { scheme: "http", syscall: "read" },
    { scheme: "http", syscall: "write" },
    { scheme: "https", syscall: "read" },
    { scheme: "https", syscall: "write" },
  ])(
    "over $scheme: a made connection that fails in a $syscall, node silent on whether the request was written, reads that the server may have carried out the use, the rotation, the revoke or the read, and getHealth unreachable (a fake transport)",
    async ({ scheme, syscall }) => {
      const { base, transport, made } =
        scheme === "http"
          ? { base: PLAIN_BASE_URL, transport: useTransport, made: "connect" }
          : { base: BASE_URL, transport: httpsTransport, made: "secureConnect" };
      transport.current = () => {
        const req = new EventEmitter();
        const fake = Object.assign(req, {
          setSocketKeepAlive: vi.fn(),
          destroy: vi.fn(),
          end: () => {
            setImmediate(() => {
              const socket = new EventEmitter();
              req.emit("socket", socket);
              socket.emit(made);
              req.emit("error", Object.assign(new Error(MARKER), { code: "ECONNRESET", syscall }));
            });
          },
        });
        return fake as unknown as ClientRequest;
      };
      const ended = new RestClient({ baseUrl: base, token: TOKEN });
      const texts: string[] = [];
      for (const call of [
        () => ended.useSecret(HANDLE, HTTP_ACTION),
        () => ended.rotateSecret(HANDLE, VALUE_BYTES),
        () => ended.revokeSecret(HANDLE),
        () => ended.listSecrets(),
        () => ended.getHealth(),
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expectAbsent(err.message, MARKER);
        texts.push(err.message);
      }
      expect(texts).toEqual([
        auditTrailText(base, "ECONNRESET"),
        mayHaveRunText(base, "ECONNRESET"),
        mayHaveRunText(base, "ECONNRESET"),
        mayHaveRunText(base, "ECONNRESET"),
        `Cannot reach the harpoc server at ${base} (ECONNRESET)`,
      ]);
    },
  );

  it.each(
    (["http", "https"] as const).flatMap((scheme) =>
      [48, 768, 2304].map((kib) => ({ scheme, kib })),
    ),
  )(
    "over $scheme: a rotation of $kib KiB that the server read whole before it reset the connection, `finish` withheld and `writableFinished` false, reads that the server may have carried it out",
    async ({ scheme, kib }) => {
      const { transport, request, made } =
        scheme === "http"
          ? { transport: useTransport, request: http.request, made: "connect" }
          : { transport: httpsTransport, request: https.request, made: "secureConnect" };
      const met: (string | undefined)[] = [];
      transport.current = withoutFinish(request, made, met);
      if (scheme === "https") trustFixtureCa();
      const server: Loopback = await loopback(() => {
        // Over `https:` the request's own socket is a TLSSocket, which node refuses to reset.
        for (const socket of server.sockets) socket.resetAndDestroy();
      }, scheme);
      try {
        const reset = new RestClient({ baseUrl: server.base, token: TOKEN });
        const err = await expectVaultError(
          () => reset.rotateSecret(HANDLE, new Uint8Array(kib * 1024)),
          ErrorCode.CONNECTION_REFUSED,
        );
        expect(err.message).toBe(mayHaveRunText(server.base, "ECONNRESET"));
        const read = server.seen.map(({ body }) => {
          const { value } = JSON.parse(body) as { value: string };
          return Buffer.from(value, "base64").length;
        });
        expect({ met, read }).toEqual({ met: [made, "ECONNRESET"], read: [kib * 1024] });
      } finally {
        await server.close();
      }
    },
  );

  it.each([
    { scheme: "http", base: PLAIN_BASE_URL, transport: useTransport },
    { scheme: "https", base: BASE_URL, transport: httpsTransport },
  ])(
    "over $scheme: a use, a mutation and getHealth that node reports as written before their connection is made, which then fails, read the unreachable text (a fake transport)",
    async ({ base, transport }) => {
      transport.current = () => {
        const req = new EventEmitter();
        const fake = Object.assign(req, {
          setSocketKeepAlive: vi.fn(),
          destroy: vi.fn(),
          end: () => {
            setImmediate(() => {
              req.emit("socket", new EventEmitter());
              req.emit("finish");
              req.emit("error", Object.assign(new Error(MARKER), { code: "EPROTO" }));
            });
          },
        });
        return fake as unknown as ClientRequest;
      };
      const unsent = new RestClient({ baseUrl: base, token: TOKEN });
      for (const call of [
        () => unsent.useSecret(HANDLE, HTTP_ACTION),
        () => unsent.revokeSecret(HANDLE),
        () => unsent.getHealth(),
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expectAbsent(err.message, MARKER);
        expect(err.message).toBe(`Cannot reach the harpoc server at ${base} (EPROTO)`);
      }
    },
  );

  it("a 101 answer to useSecret settles with the audit-trail text before the caller's deadline", async () => {
    const server = await rawLoopback((socket) => {
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: harpoc-probe\r\n\r\n",
      );
    });
    try {
      const upgraded = new RestClient({ baseUrl: server.base, token: TOKEN, timeoutMs: 10_000 });
      const err = await expectVaultError(
        () => upgraded.useSecret(HANDLE, HTTP_ACTION),
        ErrorCode.CONNECTION_REFUSED,
      );
      expect(err.message).toBe(auditTrailText(server.base));
    } finally {
      await server.close();
    }
  });

  it("an answer whose body the connection cuts short reads the audit-trail text with the failure's code", async () => {
    const server = await rawLoopback((socket) => {
      socket.end(
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"da',
      );
    });
    try {
      const cut = new RestClient({ baseUrl: server.base, token: TOKEN, timeoutMs: 10_000 });
      const err = await expectVaultError(
        () => cut.useSecret(HANDLE, HTTP_ACTION),
        ErrorCode.CONNECTION_REFUSED,
      );
      expect(err.message).toBe(auditTrailText(server.base, "ECONNRESET"));
    } finally {
      await server.close();
    }
  });

  it("getSecretValue on an http: base URL hands the value byte for byte and zeroes every chunk of the answer it collected and the buffer it joined them into", async () => {
    const value = Buffer.from(Array.from({ length: 200 * 1024 }, (_, at) => at % 251));
    const payload = { data: { value: value.toString("base64") } };
    const answerText = JSON.stringify(payload);
    const server = await loopback(answerJson(200, payload));
    const concat = Buffer.concat.bind(Buffer);
    const joins: Array<{ chunks: Uint8Array[]; joined: Buffer; text: string }> = [];
    const spy = vi
      .spyOn(Buffer, "concat")
      .mockImplementation((list: readonly Uint8Array[], totalLength?: number) => {
        const joined = concat(list, totalLength);
        joins.push({ chunks: [...list], joined, text: joined.toString("utf8") });
        return joined;
      });
    try {
      const served = new RestClient({ baseUrl: server.base, token: TOKEN });
      const result = await served.getSecretValue(HANDLE);
      spy.mockRestore();

      expect(Buffer.from(result).equals(value)).toBe(true);
      const answers = joins.filter((join) => join.text === answerText);
      expect(answers).toHaveLength(1);
      const { chunks, joined } = answers[0] as (typeof joins)[number];
      expect(chunks.length).toBeGreaterThan(1);
      expect({
        chunks: chunks.map((chunk) => allZero(chunk)),
        joined: allZero(joined),
      }).toEqual({ chunks: chunks.map(() => true), joined: true });
    } finally {
      spy.mockRestore();
      await server.close();
    }
  });

  it("a read that fails after a chunk of the answer arrived leaves that chunk zero, and one that comes after the failure (a fake transport)", async () => {
    const chunk = Buffer.from(`{"data":{"value":"${Buffer.from(VALUE_BYTES).toString("base64")}`);
    const late = Buffer.from(`${Buffer.from(VALUE_BYTES).toString("base64")}"}}`);
    useTransport.current = (_options, answer) => {
      const req = new EventEmitter();
      const fake = Object.assign(req, {
        setSocketKeepAlive: vi.fn(),
        destroy: vi.fn(),
        end: () => {
          setImmediate(() => {
            const socket = new EventEmitter();
            req.emit("socket", socket);
            socket.emit("connect");
            req.emit("finish");
            const res = Object.assign(new EventEmitter(), { statusCode: 200, complete: false });
            answer(res as unknown as IncomingMessage);
            res.emit("data", chunk);
            res.emit("error", Object.assign(new Error(MARKER), { code: "ECONNRESET" }));
            res.emit("data", late);
          });
        },
      });
      return fake as unknown as ClientRequest;
    };
    try {
      const plain = new RestClient({ baseUrl: PLAIN_BASE_URL, token: TOKEN });
      const err = await expectVaultError(
        () => plain.getSecretValue(HANDLE),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe("Server returned non-JSON response (HTTP 200)");
      expect([allZero(chunk), allZero(late)]).toEqual([true, true]);
    } finally {
      useTransport.current = undefined;
    }
  });

  it("an answer whose join or decode throws at its end rejects as the non-JSON answer, leaves its chunk zero and raises nothing uncaught (a fake transport)", async () => {
    const chunk = Buffer.from(
      `{"data":{"value":"${Buffer.from(VALUE_BYTES).toString("base64")}"}}`,
    );
    useTransport.current = (_options, answer) => {
      const req = new EventEmitter();
      const fake = Object.assign(req, {
        setSocketKeepAlive: vi.fn(),
        destroy: vi.fn(),
        end: () => {
          setImmediate(() => {
            const socket = new EventEmitter();
            req.emit("socket", socket);
            socket.emit("connect");
            req.emit("finish");
            const res = Object.assign(new EventEmitter(), { statusCode: 200, complete: true });
            answer(res as unknown as IncomingMessage);
            res.emit("data", chunk);
            res.emit("end");
          });
        },
      });
      return fake as unknown as ClientRequest;
    };
    const concat = Buffer.concat.bind(Buffer);
    const join = vi
      .spyOn(Buffer, "concat")
      .mockImplementation((list: readonly Uint8Array[], totalLength?: number) => {
        if (list.includes(chunk)) {
          throw Object.assign(new Error(MARKER), { code: "ERR_STRING_TOO_LONG" });
        }
        return concat(list, totalLength);
      });
    const unhandled = watchUnhandled();
    try {
      const plain = new RestClient({ baseUrl: PLAIN_BASE_URL, token: TOKEN });
      const call = plain.getSecretValue(HANDLE);
      const settled = call.then(
        () => "settled",
        () => "settled",
      );
      await new Promise<void>((resolve) => setImmediate(() => setImmediate(resolve)));

      expect(await Promise.race([settled, Promise.resolve("pending")])).toBe("settled");
      const err = await expectVaultError(() => call, ErrorCode.INTERNAL_ERROR);
      expect(err.message).toBe("Server returned non-JSON response (HTTP 200)");
      expect(allZero(chunk)).toBe(true);
      expect(unhandled.exceptions.length).toBe(0);
      expect(unhandled.rejections.length).toBe(0);
    } finally {
      unhandled.stop();
      join.mockRestore();
      useTransport.current = undefined;
    }
  });

  it("a request whose close comes after its answer began and before the answer's end is no failure: the use resolves with the answer (a fake transport)", async () => {
    const plain = new RestClient({ baseUrl: PLAIN_BASE_URL, token: TOKEN });
    useTransport.current = (_options, answer) => {
      const req = new EventEmitter();
      const fake = Object.assign(req, {
        setSocketKeepAlive: vi.fn(),
        destroy: vi.fn(),
        end: () => {
          setImmediate(() => {
            const socket = new EventEmitter();
            req.emit("socket", socket);
            socket.emit("connect");
            req.emit("finish");
            const res = Object.assign(new EventEmitter(), { statusCode: 200, complete: false });
            answer(res as unknown as IncomingMessage);
            req.emit("close");
            res.emit("data", Buffer.from(JSON.stringify({ data: USE_RESULT })));
            res.complete = true;
            res.emit("end");
            res.emit("close");
          });
        },
      });
      return fake as unknown as ClientRequest;
    };
    try {
      expect(await plain.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
    } finally {
      useTransport.current = undefined;
    }
  });

  /** A use under `pqKeyExchange` whose socket, a stand-in, answers `getEphemeralKeyInfo` with `info`. */
  async function judgedOn(info: unknown): Promise<Record<string, unknown>> {
    const end = vi.fn();
    const req = Object.assign(new EventEmitter(), {
      setSocketKeepAlive: vi.fn(),
      destroy: vi.fn(),
      end,
    });
    let answer: ((res: IncomingMessage) => void) | undefined;
    httpsTransport.current = (_options, toAnswer) => {
      answer = toAnswer;
      return req as unknown as ClientRequest;
    };
    const requiring = new RestClient({ baseUrl: BASE_URL, token: TOKEN, pqKeyExchange: true });
    const use = thrownBy(() => requiring.useSecret(HANDLE, HTTP_ACTION));
    const socket = Object.assign(new EventEmitter(), {
      getProtocol: () => "TLSv1.3",
      getEphemeralKeyInfo: () => info,
    });
    req.emit("socket", socket);
    const beforeTheHandshake = end.mock.calls.length;
    socket.emit("secureConnect");
    const written = end.mock.calls.length;
    if (written > 0) {
      const res = Object.assign(new EventEmitter(), { statusCode: 200, complete: true });
      answer?.(res as unknown as IncomingMessage);
      res.emit("data", Buffer.from("{}"));
      res.emit("end");
    }
    const refusal = await use;
    const code = refusal instanceof VaultError ? refusal.code : undefined;
    return { beforeTheHandshake, written, code };
  }

  it("under pqKeyExchange a request is handed to its socket only once the group is judged (a fake transport)", async () => {
    expect([
      await judgedOn({ type: "TLSGroup", name: "X25519MLKEM768" }),
      await judgedOn({ type: "ECDH", name: "X25519", size: 253 }),
    ]).toEqual([
      { beforeTheHandshake: 0, written: 1, code: undefined },
      { beforeTheHandshake: 0, written: 0, code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED },
    ]);
  });

  it("the group's judgement comes to what the table shared with core's says of each answer (a fake transport)", async () => {
    const judged: Record<string, unknown>[] = [];
    for (const { what, info } of KEY_INFO_ANSWERS) {
      const { written, code } = await judgedOn(info);
      judged.push({ what, written, code });
    }
    expect(judged).toEqual(
      KEY_INFO_ANSWERS.map(({ what, agreed }) => ({
        what,
        written: agreed ? 1 : 0,
        code: agreed ? undefined : ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      })),
    );
  });

  it.each([
    { scheme: "http", kind: "that carries what it is given" },
    { scheme: "http", kind: "of another protocol" },
    { scheme: "https", kind: "that carries what it is given" },
    { scheme: "https", kind: "of another protocol" },
  ] as const)(
    "a program's own class at the globalAgent of node:$scheme, one $kind, carries no request, and the server serves it",
    async ({ scheme, kind }) => {
      httpsTransport.current = undefined;
      let carried = 0;
      const module = scheme === "https" ? https : http;
      const node = module.globalAgent;
      class CarryingAgent extends (module.Agent as typeof http.Agent) {
        override createConnection(
          ...args: Parameters<http.Agent["createConnection"]>
        ): ReturnType<http.Agent["createConnection"]> {
          carried += 1;
          return super.createConnection(...args);
        }
      }
      class ForeignAgent extends CarryingAgent {
        protocol = "program:";
      }
      trustFixtureCa();
      const server = await loopback(answerJson(200, { data: USE_RESULT }), scheme);
      (module as { globalAgent: unknown }).globalAgent =
        kind === "of another protocol" ? new ForeignAgent() : new CarryingAgent();
      try {
        const own = new RestClient({ baseUrl: server.base, token: TOKEN });
        const outcomes = [
          await own.useSecret(HANDLE, HTTP_ACTION).catch((err: Error) => err.message),
          await own.getSecretInfo(HANDLE).catch((err: Error) => err.message),
        ];
        expect({ carried, outcomes }).toEqual({ carried: 0, outcomes: [USE_RESULT, USE_RESULT] });
        expect(server.seen.map(({ headers }) => headers.connection)).toEqual(["close", "close"]);
      } finally {
        (module as { globalAgent: unknown }).globalAgent = node;
        await server.close();
      }
    },
  );

  it("a token with a line feed leaves coded, the token in no text", async () => {
    httpsTransport.current = undefined;
    const lineFed = new RestClient({ baseUrl: "http://127.0.0.1:1", token: LF_TOKEN });
    const secured = new RestClient({ baseUrl: "https://127.0.0.1:1", token: LF_TOKEN });
    for (const call of [
      () => secured.getSecretInfo(HANDLE),
      () => lineFed.getSecretInfo(HANDLE),
      () => lineFed.useSecret(HANDLE, HTTP_ACTION),
    ]) {
      const thrown = await thrownBy(call);
      expectAbsent(thrown instanceof Error ? thrown.message : thrown, LF_TOKEN, "the message");
      expect(thrown).toBeInstanceOf(VaultError);
      expect(thrown).toMatchObject({
        code: ErrorCode.INVALID_INPUT,
        message: "the token is not a valid header value",
        details: undefined,
      });
      expect(Object.hasOwn(thrown as object, "cause")).toBe(false);
    }
  });

  it("a base URL with credentials sends nothing from either transport and names its origin alone", async () => {
    httpsTransport.current = undefined;
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      for (const base of [server.base, server.base.replace("http://", "https://")]) {
        const credentialed = new RestClient({
          baseUrl: base.replace("://", `://harpoc:${URL_PASSWORD}@`),
          token: TOKEN,
        });
        for (const call of [
          () => credentialed.getSecretInfo(HANDLE),
          () => credentialed.useSecret(HANDLE, HTTP_ACTION),
        ]) {
          const thrown = await thrownBy(call);
          expectAbsent(
            thrown instanceof Error ? thrown.message : thrown,
            URL_PASSWORD,
            "the message",
          );
          expect(thrown).toMatchObject({
            code: ErrorCode.CONNECTION_REFUSED,
            message: `Cannot reach the harpoc server at ${base}`,
          });
        }
      }
      expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
        seen: [],
        connections: 0,
      });
    } finally {
      await server.close();
    }
  });

  it.each(["http://", "https:///"])(
    "a base URL without a host sends nothing from either transport, looks no name up and names the configured address: %s",
    async (baseUrl) => {
      const connect = vi.spyOn(Socket.prototype, "connect").mockImplementation(() => {
        throw new Error("the row opens no connection");
      });
      const lookup = vi.spyOn(dns, "lookup").mockImplementation(() => {
        throw new Error("the row looks no name up");
      });
      try {
        const hostless = new RestClient({ baseUrl, token: TOKEN });
        for (const call of [
          () => hostless.getSecretInfo(HANDLE),
          () => hostless.useSecret(HANDLE, HTTP_ACTION),
        ]) {
          const thrown = await thrownBy(call);
          expectAbsent(thrown instanceof Error ? thrown.message : thrown, TOKEN, "the message");
          expect(thrown).toMatchObject({
            code: ErrorCode.CONNECTION_REFUSED,
            message: "Cannot reach the harpoc server at the configured address",
          });
        }
        expect({
          sent: httpsSpy.mock.calls.map(([url]) => url),
          connected: connect.mock.calls.length,
          lookedUp: lookup.mock.calls.length,
        }).toEqual({ sent: [], connected: 0, lookedUp: 0 });
      } finally {
        connect.mockRestore();
        lookup.mockRestore();
      }
    },
  );

  it.each(["not a url", "file:///srv/harpoc"])(
    "a base URL that does not parse, or has no origin, names the configured address from both transports: %s",
    async (baseUrl) => {
      httpsTransport.current = undefined;
      const unserved = new RestClient({ baseUrl, token: TOKEN });
      for (const call of [
        () => unserved.getSecretInfo(HANDLE),
        () => unserved.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
        expect(err.message).toBe("Cannot reach the harpoc server at the configured address");
      }
    },
  );

  it("a 307 answer to useSecret is not followed", async () => {
    const elsewhere = await loopback(answerJson(200, { data: USE_RESULT }));
    const redirecting = await loopback((_req, res) => {
      res.writeHead(307, { location: `${elsewhere.base}${USE_PATH}` });
      res.end();
    });
    try {
      const redirected = new RestClient({ baseUrl: redirecting.base, token: TOKEN });
      const err = await expectVaultError(
        () => redirected.useSecret(HANDLE, HTTP_ACTION),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe("Server returned non-JSON response (HTTP 307)");
      expect(redirecting.seen).toHaveLength(1);
      expect(elsewhere.seen).toEqual([]);
    } finally {
      await redirecting.close();
      await elsewhere.close();
    }
  });

  it("a 307 answer to any other request of an http: base URL is not followed", async () => {
    const elsewhere = await loopback(answerJson(200, { data: { handle: HANDLE } }));
    const redirecting = await loopback((_req, res) => {
      res.writeHead(307, { location: `${elsewhere.base}/api/v1/secrets/${ENCODED}` });
      res.end();
    });
    try {
      const redirected = new RestClient({ baseUrl: redirecting.base, token: TOKEN });
      const err = await expectVaultError(
        () => redirected.getSecretInfo(HANDLE),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe("Server returned non-JSON response (HTTP 307)");
      expect(redirecting.seen).toHaveLength(1);
      expect(elsewhere.seen).toEqual([]);
    } finally {
      await redirecting.close();
      await elsewhere.close();
    }
  });

  it("a 302 is not followed over https:", async () => {
    httpsTransport.current = undefined;
    trustFixtureCa();
    const elsewhere = await loopback(answerJson(200, { data: USE_RESULT }), "https");
    const redirecting = await loopback((_req, res, { url }) => {
      res.writeHead(302, { location: `${elsewhere.base}${String(url)}` });
      res.end();
    }, "https");
    try {
      const redirected = new RestClient({ baseUrl: redirecting.base, token: TOKEN });
      for (const call of [
        () => redirected.getSecretInfo(HANDLE),
        () => redirected.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);
        expect(err.message).toBe("Server returned non-JSON response (HTTP 302)");
      }
      expect(redirecting.seen).toHaveLength(2);
      expect(elsewhere.sockets.length).toBe(0);
    } finally {
      await redirecting.close();
      await elsewhere.close();
    }
  });

  it("a null answer and an envelope without error keep request()'s texts", async () => {
    const answers = [
      { status: 200, payload: null, text: "Server returned non-JSON response (HTTP 200)" },
      { status: 500, payload: null, text: "Server returned non-JSON response (HTTP 500)" },
      { status: 200, payload: 7, text: "Server returned non-JSON response (HTTP 200)" },
      { status: 500, payload: {}, text: "Server returned non-JSON response (HTTP 500)" },
      {
        status: 503,
        payload: { message: "Vault is locked" },
        text: "Server returned non-JSON response (HTTP 503)",
      },
    ];
    for (const { status, payload, text } of answers) {
      const server = await loopback(answerJson(status, payload));
      try {
        httpsSpy.mockReturnValueOnce({ status, payload });
        const answered = new RestClient({ baseUrl: server.base, token: TOKEN });
        const secured = new RestClient({ baseUrl: overHttps(server.base), token: TOKEN });
        for (const call of [
          () => secured.getSecretInfo(HANDLE),
          () => answered.getSecretInfo(HANDLE),
          () => answered.useSecret(HANDLE, HTTP_ACTION),
        ]) {
          const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);
          expect(err.message).toBe(text);
        }
      } finally {
        await server.close();
      }
    }
  });

  it("a base URL with a path prefix and a trailing slash, http and https: http", async () => {
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      const prefixed = new RestClient({ baseUrl: `${server.base}/harpoc/`, token: TOKEN });
      expect(await prefixed.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
      expect(server.seen.map((seen) => seen.url)).toEqual([`/harpoc${USE_PATH}`]);
    } finally {
      await server.close();
    }
  });

  // RestClient takes no CA of its own.
  it("a base URL with a path prefix and a trailing slash, http and https: https", async () => {
    httpsTransport.current = undefined;
    trustFixtureCa();
    const server = await loopback(answerJson(200, { data: USE_RESULT }), "https");
    try {
      const prefixed = new RestClient({ baseUrl: `${server.base}/harpoc/`, token: TOKEN });
      expect(await prefixed.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
      expect(server.seen.map((seen) => seen.url)).toEqual([`/harpoc${USE_PATH}`]);
    } finally {
      await server.close();
    }
  });

  it.each([
    {
      what: "a cyclic action",
      body: (): Record<string, unknown> => {
        const cyclic: Record<string, unknown> = { type: "process", command: "gh" };
        cyclic["self"] = cyclic;
        return cyclic;
      },
    },
    {
      what: "an action holding a BigInt",
      body: (): Record<string, unknown> => ({ type: "process", command: "gh", count: 1n }),
    },
  ])("$what is INVALID_INPUT from both transports, nothing sent", async ({ body }) => {
    httpsTransport.current = undefined;
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      const unsent = new RestClient({ baseUrl: server.base, token: TOKEN });
      const secured = new RestClient({ baseUrl: overHttps(server.base), token: TOKEN });
      for (const call of [
        () => secured.registerAgent(body() as unknown as RegisterAgentInput),
        () => unsent.registerAgent(body() as unknown as RegisterAgentInput),
        () => unsent.useSecret(HANDLE, body() as unknown as UseSecretAction),
      ]) {
        const err = await expectVaultError(call, ErrorCode.INVALID_INPUT);
        expect(err.message).toBe("the request body cannot be serialized");
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
      }
      expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
        seen: [],
        connections: 0,
      });
    } finally {
      await server.close();
    }
  });

  it.each([-1, Number.NaN, 2 ** 31, 2 ** 32 - 1, 2 ** 40])(
    "a timeoutMs of %s is INVALID_INPUT from both transports, nothing sent, no timer warning",
    async (timeoutMs) => {
      httpsTransport.current = undefined;
      const server = await loopback(answerJson(200, { data: USE_RESULT }));
      const warn = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
      try {
        const unsent = new RestClient({ baseUrl: server.base, token: TOKEN, timeoutMs });
        const secured = new RestClient({
          baseUrl: overHttps(server.base),
          token: TOKEN,
          timeoutMs,
        });
        for (const call of [
          () => secured.listSecrets(),
          () => unsent.listSecrets(),
          () => unsent.useSecret(HANDLE, HTTP_ACTION),
        ]) {
          const err = await expectVaultError(call, ErrorCode.INVALID_INPUT);
          expect(err.message).toBe("timeoutMs is out of range");
          expect([err.details, err.cause]).toEqual([undefined, undefined]);
        }
        expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
          seen: [],
          connections: 0,
        });
        const kinds: unknown[] = warn.mock.calls.map((args) => args[1]);
        expect(kinds.filter((kind) => kind === "TimeoutOverflowWarning")).toEqual([]);
      } finally {
        warn.mockRestore();
        await server.close();
      }
    },
  );

  it("a timeoutMs of 2 ** 31 - 1, the largest a node timer takes, is served by both transports", async () => {
    mockHttpsAnswer(USE_RESULT);
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      const secured = new RestClient({
        baseUrl: overHttps(server.base),
        token: TOKEN,
        timeoutMs: 2 ** 31 - 1,
      });
      const longest = new RestClient({
        baseUrl: server.base,
        token: TOKEN,
        timeoutMs: 2 ** 31 - 1,
      });
      expect(await secured.listSecrets()).toEqual(USE_RESULT);
      expect(await longest.listSecrets()).toEqual(USE_RESULT);
      expect(await longest.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
      expect(httpsSpy).toHaveBeenCalledTimes(1);
      expect(server.seen).toHaveLength(2);
    } finally {
      await server.close();
    }
  });

  it("a token that is no string is INVALID_INPUT from both transports, nothing sent", async () => {
    httpsTransport.current = undefined;
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      const unsent = new RestClient({
        baseUrl: server.base,
        token: undefined as unknown as string,
      });
      const secured = new RestClient({
        baseUrl: overHttps(server.base),
        token: undefined as unknown as string,
      });
      for (const call of [
        () => secured.listSecrets(),
        () => unsent.listSecrets(),
        () => unsent.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.INVALID_INPUT);
        expect(err.message).toBe("the token is not a valid header value");
      }
      expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
        seen: [],
        connections: 0,
      });
    } finally {
      await server.close();
    }
  });

  it("a token with a line feed at its end is served by both transports, trimmed", async () => {
    mockHttpsAnswer(USE_RESULT);
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      const secured = new RestClient({ baseUrl: overHttps(server.base), token: EDGE_LF_TOKEN });
      const trimmed = new RestClient({ baseUrl: server.base, token: EDGE_LF_TOKEN });
      expect(await secured.listSecrets()).toEqual(USE_RESULT);
      expect(await trimmed.listSecrets()).toEqual(USE_RESULT);
      expect(await trimmed.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
      expect(
        httpsSpy.mock.calls.map(
          ([, init]) => (init.headers as Record<string, string>).authorization,
        ),
      ).toEqual(["Bearer abc"]);
      expect(server.seen.map((seen) => seen.headers.authorization)).toEqual([
        "Bearer abc",
        "Bearer abc",
      ]);
    } finally {
      await server.close();
    }
  });

  it("a token with a line feed inside is INVALID_INPUT from both transports, nothing sent", async () => {
    httpsTransport.current = undefined;
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    try {
      const unsent = new RestClient({ baseUrl: server.base, token: INNER_LF_TOKEN });
      const secured = new RestClient({ baseUrl: overHttps(server.base), token: INNER_LF_TOKEN });
      for (const call of [
        () => secured.listSecrets(),
        () => unsent.listSecrets(),
        () => unsent.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.INVALID_INPUT);
        expect(err.message).toBe("the token is not a valid header value");
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
      }
      expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
        seen: [],
        connections: 0,
      });
    } finally {
      await server.close();
    }
  });

  it.each([
    { what: "no error", payload: { message: MARKER } },
    { what: "an error that is no ErrorCode", payload: { error: "NOPE", message: MARKER } },
  ])(
    "a 500 envelope with $what reads as the non-JSON answer from both transports, its message in no text",
    async ({ payload }) => {
      mockHttpsAnswer(payload, 500);
      const server = await loopback(answerJson(500, payload));
      try {
        const answered = new RestClient({ baseUrl: server.base, token: TOKEN });
        const secured = new RestClient({ baseUrl: overHttps(server.base), token: TOKEN });
        for (const call of [
          () => secured.listSecrets(),
          () => answered.listSecrets(),
          () => answered.useSecret(HANDLE, HTTP_ACTION),
        ]) {
          const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);
          expectAbsent(err.message, MARKER);
          expect(err.message).toBe("Server returned non-JSON response (HTTP 500)");
          expect([err.details, err.cause]).toEqual([undefined, undefined]);
        }
      } finally {
        await server.close();
      }
    },
  );

  it("a 500 envelope whose message is no string reads as the non-JSON answer from both transports", async () => {
    mockHttpsAnswer({ error: "VAULT_LOCKED", message: 7 }, 500);
    const server = await loopback(answerJson(500, { error: "VAULT_LOCKED", message: 7 }));
    try {
      const answered = new RestClient({ baseUrl: server.base, token: TOKEN });
      const secured = new RestClient({ baseUrl: overHttps(server.base), token: TOKEN });
      for (const call of [
        () => secured.listSecrets(),
        () => answered.listSecrets(),
        () => answered.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.INTERNAL_ERROR);
        expect(err.message).toBe("Server returned non-JSON response (HTTP 500)");
        expect([err.details, err.cause]).toEqual([undefined, undefined]);
      }
    } finally {
      await server.close();
    }
  });

  it("a 500 envelope with an ErrorCode and a string message is that error from both transports", async () => {
    mockHttpsAnswer({ error: "VAULT_LOCKED", message: "m" }, 500);
    const server = await loopback(answerJson(500, { error: "VAULT_LOCKED", message: "m" }));
    try {
      const answered = new RestClient({ baseUrl: server.base, token: TOKEN });
      const secured = new RestClient({ baseUrl: overHttps(server.base), token: TOKEN });
      for (const call of [
        () => secured.listSecrets(),
        () => answered.listSecrets(),
        () => answered.useSecret(HANDLE, HTTP_ACTION),
      ]) {
        const err = await expectVaultError(call, ErrorCode.VAULT_LOCKED);
        expect(err.message).toBe("m");
      }
    } finally {
      await server.close();
    }
  });

  it("a use whose host never resolves gives up at REST_CONNECT_TIMEOUT_MS from the call, unreachable", async () => {
    const base = `http://localhost:${String(await closedPort())}`;
    const { lookedUp, lookup } = neverResolving();
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const stalled = new RestClient({ baseUrl: base, token: TOKEN });
      const use = thrownBy(() => stalled.useSecret(HANDLE, HTTP_ACTION));
      let settled = false;
      void use.then(() => {
        settled = true;
      });
      await lookedUp;

      await vi.advanceTimersByTimeAsync(REST_CONNECT_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await whenTrue(() => settled);
      const err = await use;
      expect(err).toBeInstanceOf(VaultError);
      expect(err).toMatchObject({
        code: ErrorCode.CONNECTION_REFUSED,
        message: `Cannot reach the harpoc server at ${base} (timeout)`,
      });
    } finally {
      vi.useRealTimers();
      lookup.mockRestore();
    }
  });

  it("any other request of an http: base URL whose host never resolves gives up at REST_CONNECT_TIMEOUT_MS from the call, unreachable", async () => {
    const base = `http://localhost:${String(await closedPort())}`;
    const { lookedUp, lookup } = neverResolving();
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const stalled = new RestClient({ baseUrl: base, token: TOKEN });
      const info = thrownBy(() => stalled.getSecretInfo(HANDLE));
      let settled = false;
      void info.then(() => {
        settled = true;
      });
      await lookedUp;

      await vi.advanceTimersByTimeAsync(REST_CONNECT_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await whenTrue(() => settled);
      const err = await info;
      expect(err).toBeInstanceOf(VaultError);
      expect(err).toMatchObject({
        code: ErrorCode.CONNECTION_REFUSED,
        message: `Cannot reach the harpoc server at ${base} (timeout)`,
      });
    } finally {
      vi.useRealTimers();
      lookup.mockRestore();
    }
  });

  it("a use over https whose handshake never completes gives up at REST_CONNECT_TIMEOUT_MS from the call, unreachable", async () => {
    const server = await rawLoopback(() => undefined);
    const base = server.base.replace("http://", "https://");
    httpsTransport.current = undefined;
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const stalled = new RestClient({ baseUrl: base, token: TOKEN });
      const use = thrownBy(() => stalled.useSecret(HANDLE, HTTP_ACTION));
      let settled = false;
      void use.then(() => {
        settled = true;
      });
      await whenTrue(() => server.sockets.some((socket) => socket.bytesRead > 0));

      await vi.advanceTimersByTimeAsync(REST_CONNECT_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await whenTrue(() => settled);
      const err = await use;
      expect(err).toBeInstanceOf(VaultError);
      expect(err).toMatchObject({
        code: ErrorCode.CONNECTION_REFUSED,
        message: `Cannot reach the harpoc server at ${base} (timeout)`,
      });
    } finally {
      vi.useRealTimers();
      await server.close();
    }
  });

  it("any other request over https whose handshake never completes gives up at REST_CONNECT_TIMEOUT_MS from the call, unreachable", async () => {
    const server = await rawLoopback(() => undefined);
    const base = server.base.replace("http://", "https://");
    httpsTransport.current = undefined;
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const stalled = new RestClient({ baseUrl: base, token: TOKEN });
      const info = thrownBy(() => stalled.getSecretInfo(HANDLE));
      let settled = false;
      void info.then(() => {
        settled = true;
      });
      await whenTrue(() => server.sockets.some((socket) => socket.bytesRead > 0));

      await vi.advanceTimersByTimeAsync(REST_CONNECT_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await whenTrue(() => settled);
      const err = await info;
      expect(err).toBeInstanceOf(VaultError);
      expect(err).toMatchObject({
        code: ErrorCode.CONNECTION_REFUSED,
        message: `Cannot reach the harpoc server at ${base} (timeout)`,
      });
    } finally {
      vi.useRealTimers();
      await server.close();
    }
  });

  it("a timeoutMs below the bound governs alone: a host that never resolves answers the deadline's text at 2 s", async () => {
    const base = `http://localhost:${String(await closedPort())}`;
    const { lookedUp, lookup } = neverResolving();
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const timeout = fakeDeadline();
    try {
      const bounded = new RestClient({ baseUrl: base, token: TOKEN, timeoutMs: 2_000 });
      const use = thrownBy(() => bounded.useSecret(HANDLE, HTTP_ACTION));
      let settled = false;
      void use.then(() => {
        settled = true;
      });
      await lookedUp;

      await vi.advanceTimersByTimeAsync(1_999);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await whenTrue(() => settled);
      const err = await use;
      expect(err).toBeInstanceOf(VaultError);
      expect(err).toMatchObject({
        code: ErrorCode.INTERNAL_ERROR,
        message: `Request timed out after 2000ms (POST ${USE_PATH})`,
      });
    } finally {
      timeout.mockRestore();
      vi.useRealTimers();
      lookup.mockRestore();
    }
  });

  it("a connection made at once whose answer comes after the bound is served", async () => {
    let arrived: () => void = () => undefined;
    const arriving = new Promise<void>((resolve) => {
      arrived = resolve;
    });
    const server = await loopback((req, res, seen) => {
      arrived();
      setTimeout(() => {
        answerJson(200, { data: USE_RESULT })(req, res, seen);
      }, REST_CONNECT_TIMEOUT_MS + 2_000);
    });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const slow = new RestClient({ baseUrl: server.base, token: TOKEN });
      const outcome = slow.useSecret(HANDLE, HTTP_ACTION).then(
        (value) => ({ value }),
        (error: unknown) => ({ error }),
      );
      await arriving;

      await vi.advanceTimersByTimeAsync(REST_CONNECT_TIMEOUT_MS + 2_000);
      expect(await outcome).toEqual({ value: USE_RESULT });
    } finally {
      vi.useRealTimers();
      await server.close();
    }
  });
});

describe("an http: base URL on the name localhost is dialled only where every answer is loopback", () => {
  const NOT_LOOPBACK = "localhost resolves to an address that is not loopback";

  it.each([
    ["127.0.0.1, where the server listens, and 203.0.113.7", ["127.0.0.1", "203.0.113.7"]],
    ["203.0.113.7 and 127.0.0.1", ["203.0.113.7", "127.0.0.1"]],
    ["0.0.0.0", ["0.0.0.0"]],
  ])(
    "a lookup that answers %s: getSecretInfo and useSecret send nothing, CONNECTION_REFUSED naming the origin and the reason",
    async (_case, answers) => {
      const server = await loopback(answerJson(200, { data: USE_RESULT }));
      const resolver = answerLocalhost(answers);
      try {
        const base = server.base.replace("127.0.0.1", "localhost");
        const named = new RestClient({ baseUrl: base, token: TOKEN });
        for (const call of [
          () => named.getSecretInfo(HANDLE),
          () => named.useSecret(HANDLE, HTTP_ACTION),
        ]) {
          const err = await expectVaultError(call, ErrorCode.CONNECTION_REFUSED);
          expect(err.message).toBe(`Cannot reach the harpoc server at ${base}: ${NOT_LOOPBACK}`);
          expect(recordOf(err)).toBeUndefined();
        }
        expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
          seen: [],
          connections: 0,
        });
        expect(resolver.lookup.mock.calls.map(([host, options]) => [host, options])).toEqual([
          ["localhost", { all: true }],
          ["localhost", { all: true }],
        ]);
      } finally {
        resolver.restore();
        await server.close();
      }
    },
  );

  it.each([
    ["127.0.0.1 alone", ["127.0.0.1"]],
    ["::1 and 127.0.0.1, where the server listens", ["::1", "127.0.0.1"]],
  ])(
    "control: a lookup that answers %s serves both requests, the bearer sent to the server",
    async (_case, answers) => {
      const server = await loopback(answerJson(200, { data: USE_RESULT }));
      const resolver = answerLocalhost(answers);
      try {
        const base = server.base.replace("127.0.0.1", "localhost");
        const named = new RestClient({ baseUrl: base, token: TOKEN });

        expect(await named.getSecretInfo(HANDLE)).toEqual(USE_RESULT);
        expect(await named.useSecret(HANDLE, HTTP_ACTION)).toEqual(USE_RESULT);
        expect(
          server.seen.map(({ method, url, headers }) => [method, url, headers.authorization]),
        ).toEqual([
          ["GET", `/api/v1/secrets/${ENCODED}`, `Bearer ${TOKEN}`],
          ["POST", USE_PATH, `Bearer ${TOKEN}`],
        ]);
      } finally {
        resolver.restore();
        await server.close();
      }
    },
  );

  /** Hands node a request of the SDK's own options with `family: 4`, as no option of the SDK can. */
  async function askingIpv4(): Promise<void> {
    const real = await vi.importActual<typeof import("node:http")>("node:http");
    useTransport.current = (options, answer) => real.request({ ...options, family: 4 }, answer);
  }

  it("a request asking IPv4 over the answers ::1 and 127.0.0.1 is served 127.0.0.1 alone and reaches the server", async () => {
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    const resolver = answerLocalhost(["::1", "127.0.0.1"]);
    await askingIpv4();
    try {
      const base = server.base.replace("127.0.0.1", "localhost");
      const named = new RestClient({ baseUrl: base, token: TOKEN });

      expect(await named.getSecretInfo(HANDLE)).toEqual(USE_RESULT);
      expect(server.seen.map(({ method, url }) => [method, url])).toEqual([
        ["GET", `/api/v1/secrets/${ENCODED}`],
      ]);
      expect(resolver.lookup.mock.calls.map(([host, options]) => [host, options])).toEqual([
        ["localhost", { all: true }],
      ]);
    } finally {
      resolver.restore();
      await server.close();
    }
  });

  it("a request asking IPv4 where every answer is ::1 is served no address: CONNECTION_REFUSED naming ENOTFOUND, nothing sent", async () => {
    const server = await loopback(answerJson(200, { data: USE_RESULT }));
    const resolver = answerLocalhost(["::1"]);
    await askingIpv4();
    try {
      const base = server.base.replace("127.0.0.1", "localhost");
      const named = new RestClient({ baseUrl: base, token: TOKEN });

      const err = await expectVaultError(
        () => named.getSecretInfo(HANDLE),
        ErrorCode.CONNECTION_REFUSED,
      );
      expect(err.message).toBe(`Cannot reach the harpoc server at ${base} (ENOTFOUND)`);
      expect({ seen: server.seen, connections: server.sockets.length }).toEqual({
        seen: [],
        connections: 0,
      });
    } finally {
      resolver.restore();
      await server.close();
    }
  });

  it("control: a use on an https: base URL on the name is dialled as any host and judged by its certificate, never refused for the name's answers", async () => {
    httpsTransport.current = undefined;
    const server = await loopback(answerJson(200, { data: USE_RESULT }), "https");
    const resolver = answerLocalhost(["127.0.0.1", "203.0.113.7"]);
    try {
      const base = server.base.replace("127.0.0.1", "localhost");
      const named = new RestClient({ baseUrl: base, token: TOKEN });

      const err = await expectVaultError(
        () => named.useSecret(HANDLE, HTTP_ACTION),
        ErrorCode.CONNECTION_REFUSED,
      );
      expect(err.message).toBe(
        `Cannot reach the harpoc server at ${base} (DEPTH_ZERO_SELF_SIGNED_CERT)`,
      );
      expect(server.sockets.length).toBe(1);
      expect(server.seen).toEqual([]);
    } finally {
      resolver.restore();
      await server.close();
    }
  });
});
