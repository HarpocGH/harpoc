import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { Command } from "commander";
import { AuditEventType, type CertificateStatus, type Permission } from "@harpoc/shared";

const { mockEngine, mockManager, mockCertManager, mockResolveSecretValue, mockPromptConfirm } =
  vi.hoisted(() => {
    const manager = {
      importCertificate: vi.fn(),
      generateCsr: vi.fn(),
      issueWithAcme: vi.fn(),
      renewCertificate: vi.fn(),
      rekeyCertificate: vi.fn(),
    };
    return {
      mockEngine: {
        listSecrets: vi.fn(),
        getSecretInfo: vi.fn(),
        getSecretValue: vi.fn(),
        createSecret: vi.fn(),
        rotateSecret: vi.fn(),
        revokeSecret: vi.fn(),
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
        getAuditChainTail: vi.fn(),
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
        verifyToken: vi.fn(),
        auditScopeRefusal: vi.fn(),
        destroy: vi.fn().mockResolvedValue(undefined),
      },
      mockManager: manager,
      mockCertManager: vi.fn(function () {
        return manager;
      }),
      mockResolveSecretValue: vi.fn(),
      mockPromptConfirm: vi.fn(),
    };
  });

vi.mock("../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  resolveSecretId: vi.fn().mockResolvedValue("sid-1"),
  refuseEmptyVaultDir: vi.fn(),
}));
// Partial: `cert import` also reads MAX_SECRET_FILE_BYTES from this module, and
// a factory that returns only the faked function makes that import a load-time
// failure rather than a scope refusal.
vi.mock("../utils/secret-value.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../utils/secret-value.js")>()),
  resolveSecretValue: mockResolveSecretValue,
}));
vi.mock("../utils/prompt.js", () => ({ promptConfirm: mockPromptConfirm }));

// Four of the five cert commands reach the vault through CertManager, not
// through an engine method the mock above can stand in for: `cert renew` and
// the three creation entry points would otherwise generate key pairs, bind a
// challenge responder and talk to a live ACME CA. The manager is faked at the
// module boundary for the same reason issue-renew.test.ts fakes it — what this
// map pins is the scope gate in front of the work, not the work.
vi.mock("@harpoc/cert-manager", () => ({ CertManager: mockCertManager }));

import { resolveSecretId } from "../utils/vault-loader.js";
import { buildProgram } from "../program.js";
import { spyCli, tokenFixture, type CliSpies } from "../__fixtures__/cli-harness.js";

const FIXTURES = new URL("../__fixtures__/certs/", import.meta.url);
const KEY_PATH = fileURLToPath(new URL("rsa-key.pem", FIXTURES));
const CERT_PATH = fileURLToPath(new URL("rsa-cert.pem", FIXTURES));
const TEMPLATE_PATH = fileURLToPath(new URL("../__fixtures__/render/env.tmpl", import.meta.url));

// The public key line of core's injection/__fixtures__/ssh-public-keys.ts (ssh-keygen 10.0p2).
const HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx";
/** The render entry `env.tmpl` describes with the flags of the `secret render set` row. */
const ENV_ENTRY = {
  name: "env",
  host: "h1.example",
  port: 22,
  user: "deploy",
  path: "/srv/app/.env",
  host_keys: [HOST_KEY],
  template: "TOKEN={{secret://bot-token}}\n",
};
const ENV_DIGEST = "7c6a834469ef5a6c2a4b422775e89bf38a601de3f618e3615c684734ca914b66";

const INFO = {
  handle: "secret://k",
  name: "k",
  type: "api_key",
  project: null,
  status: "active",
  version: 1,
  createdAt: 0,
  updatedAt: 0,
  expiresAt: null,
  rotatedAt: null,
};

const CERT_STATUS: CertificateStatus = {
  secret_id: "sid-1",
  subject: "CN=fixture.example.com",
  issuer: "CN=fixture.example.com",
  not_before: 1_787_000_000_000,
  not_after: 2_102_000_000_000,
  auto_renew: false,
  renewal_status: "ok",
  key_algorithm: "RSA 2048",
  key_class: "flagged",
};

const AGENT = {
  id: "agent-1",
  name: "bot",
  description: null,
  owner: null,
  status: "active",
  created_at: 0,
  updated_at: 0,
  deactivated_at: null,
  last_active_at: null,
  active_tokens: 0,
  grants: 0,
};

const POLICY = {
  id: "pol-1",
  secret_id: "sid-1",
  principal_type: "agent",
  principal_id: "bot",
  permissions: ["use"],
  created_at: 0,
  expires_at: null,
};

function tokenCommandPaths(parent: Command, prefix: string[] = []): string[][] {
  const paths: string[][] = [];
  for (const child of parent.commands) {
    const path = [...prefix, child.name()];
    if (child.options.some((option) => option.long === "--token")) paths.push(path);
    paths.push(...tokenCommandPaths(child, path));
  }
  return paths;
}

/**
 * The command path a row's argv types after `harpoc`: the longest token-bearing
 * path it starts with.
 */
function commandPathOf(argv: string[]): string {
  const [longest] = tokenCommandPaths(buildProgram())
    .filter((path) => path.every((segment, i) => argv[i] === segment))
    .sort((a, b) => b.length - a.length);
  return (longest ?? []).join(" ");
}

async function run(args: string[]): Promise<void> {
  const program = buildProgram();
  program.exitOverride();
  program.configureOutput({ writeErr: () => {} });
  await program.parseAsync(["node", "harpoc", ...args]);
}

/**
 * A row's `call` is the mock the command must reach once the token carries the
 * permission — an engine method for the commands that address the engine
 * directly, a CertManager method for the cert commands whose work the manager
 * owns (neither `renewCertificate` nor the three creation entry points exist on
 * the engine, so there is no engine-side probe that would mean the same thing).
 * The names are disjoint across the two mocks.
 */
const PROBES = { ...mockEngine, ...mockManager };

interface Row {
  argv: string[];
  permission: Permission;
  call: keyof typeof PROBES;
  resolve?: AuditEventType | "default";
  callerArg?: Partial<Record<keyof typeof mockEngine, number>>;
}

// No "secret use" row: use is pinned in secret/use.test.ts.
const ROWS: Row[] = [
  { argv: ["secret", "list"], permission: "list", call: "listSecrets" },
  { argv: ["secret", "get", "secret://k"], permission: "read", call: "getSecretInfo" },
  { argv: ["secret", "get", "secret://k", "--value"], permission: "read", call: "getSecretValue" },
  { argv: ["secret", "set", "k"], permission: "create", call: "createSecret" },
  { argv: ["secret", "rotate", "secret://k"], permission: "rotate", call: "rotateSecret" },
  {
    argv: ["secret", "delete", "secret://k", "--confirm"],
    permission: "revoke",
    call: "revokeSecret",
  },
  {
    argv: ["secret", "allow", "secret://k", "--show"],
    permission: "read",
    call: "getInjectionPolicy",
  },
  {
    argv: ["secret", "allow", "secret://k", "--url", "https://api.example.com/*"],
    permission: "admin",
    call: "setInjectionPolicy",
  },
  {
    argv: ["secret", "mcp-server", "secret://k", "--show"],
    permission: "read",
    call: "getMcpServerConfig",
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
    permission: "rotate",
    call: "setMcpServerConfig",
  },
  {
    argv: ["secret", "mcp-server", "secret://k", "--delete"],
    permission: "rotate",
    call: "deleteMcpServerConfig",
  },
  {
    argv: ["secret", "connection", "secret://k", "--show"],
    permission: "read",
    call: "getConnectionConfig",
  },
  {
    argv: ["secret", "connection", "secret://k", "--db-tls", "require"],
    permission: "rotate",
    call: "setConnectionConfig",
  },
  {
    argv: ["secret", "connection", "secret://k", "--delete"],
    permission: "rotate",
    call: "deleteConnectionConfig",
  },
  {
    argv: ["secret", "render", "list", "secret://k"],
    permission: "read",
    call: "getInjectionPolicy",
    resolve: "default",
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
    permission: "admin",
    call: "setInjectionPolicy",
    resolve: AuditEventType.POLICY_GRANT,
  },
  {
    argv: ["secret", "render", "remove", "secret://k", "--entry", "env"],
    permission: "admin",
    call: "setInjectionPolicy",
  },
  {
    argv: [
      "secret",
      "render",
      "approve",
      "secret://k",
      "--key",
      "secret://k",
      "--entry",
      "env",
      "--confirm",
    ],
    permission: "admin",
    call: "setInjectionPolicy",
    resolve: AuditEventType.POLICY_GRANT,
  },
  {
    argv: ["secret", "render", "revoke", "secret://k", "--key", "secret://k", "--entry", "env"],
    permission: "admin",
    call: "setInjectionPolicy",
    resolve: AuditEventType.POLICY_GRANT,
  },
  {
    argv: ["policy", "list", "secret://k"],
    permission: "read",
    call: "listPolicies",
    resolve: "default",
  },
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
      "use",
    ],
    permission: "admin",
    call: "grantPolicy",
    resolve: AuditEventType.POLICY_GRANT,
  },
  {
    argv: ["policy", "revoke", "pol-1", "--secret", "secret://k"],
    permission: "admin",
    call: "revokePolicy",
    resolve: AuditEventType.POLICY_REVOKE,
  },
  { argv: ["audit"], permission: "admin", call: "queryAudit" },
  { argv: ["audit", "verify"], permission: "admin", call: "verifyAuditChain" },
  { argv: ["audit", "anchor"], permission: "admin", call: "getAuditChainTail" },
  {
    argv: ["oauth", "status", "secret://k"],
    permission: "read",
    call: "getOAuthTokenStatus",
    resolve: "default",
  },
  {
    argv: ["oauth", "refresh", "secret://k"],
    permission: "rotate",
    call: "refreshOAuthToken",
    resolve: AuditEventType.OAUTH_REFRESH,
  },
  {
    argv: ["cert", "status", "secret://k"],
    permission: "read",
    call: "getCertificateStatus",
    resolve: "default",
  },
  {
    argv: ["cert", "renew", "secret://k"],
    permission: "rotate",
    call: "renewCertificate",
    resolve: AuditEventType.CERT_RENEW,
  },
  {
    argv: ["cert", "renew", "secret://k", "--rekey", "--email", "ops@example.com"],
    permission: "rotate",
    call: "rekeyCertificate",
    resolve: AuditEventType.CERT_RENEW,
  },
  // The attach step writes through the engine
  // directly — `rotate` on the handle, the cert.issue event type, the caller on
  // the write, whose answer it prints.
  {
    argv: ["cert", "attach", "secret://k", "--cert", CERT_PATH],
    permission: "rotate",
    call: "updateCertificate",
    resolve: AuditEventType.CERT_ISSUE,
    callerArg: { updateCertificate: 4 },
  },
  // The three creation-scoped cert commands take the same shape `secret set`
  // does — one row apiece, `create` as the permission — because `create` is not
  // grantable per secret: token scope alone governs it, so the row is the whole
  // contract.
  {
    argv: ["cert", "import", "k", "--key", KEY_PATH, "--cert", CERT_PATH],
    permission: "create",
    call: "importCertificate",
  },
  {
    argv: ["cert", "csr", "k", "--subject", "fixture.example.com"],
    permission: "create",
    call: "generateCsr",
  },
  {
    argv: ["cert", "issue", "k", "--domains", "example.com", "--email", "ops@example.com"],
    permission: "create",
    call: "issueWithAcme",
  },
  // Agent governance (v1.4): no per-secret referent, so `admin` at the
  // interface is the whole gate — the same permission the REST routes check.
  // The matrix cell names a secret on top of that, and its row is the `admin`
  // one for the same reason `policy grant`'s is.
  {
    argv: ["agent", "register", "bot"],
    permission: "admin",
    call: "registerAgent",
    callerArg: { registerAgent: 1 },
  },
  {
    argv: ["agent", "list"],
    permission: "admin",
    call: "listAgents",
    callerArg: { listAgents: 1 },
  },
  {
    argv: ["agent", "show", "bot"],
    permission: "admin",
    call: "getAgent",
    callerArg: { getAgent: 1 },
  },
  {
    argv: ["agent", "update", "bot", "--owner", "ops"],
    permission: "admin",
    call: "updateAgent",
    callerArg: { getAgent: 1, updateAgent: 2 },
  },
  {
    argv: ["agent", "deactivate", "bot"],
    permission: "admin",
    call: "deactivateAgent",
    callerArg: { deactivateAgent: 1 },
  },
  {
    argv: ["agent", "activate", "bot"],
    permission: "admin",
    call: "activateAgent",
    callerArg: { activateAgent: 1 },
  },
  {
    argv: ["agent", "delete", "bot", "--confirm"],
    permission: "admin",
    call: "deleteAgent",
    callerArg: { getAgent: 1, deleteAgent: 1 },
  },
  {
    argv: ["agent", "permissions", "bot", "secret://k", "--permissions", "use"],
    permission: "admin",
    call: "setAgentPermissions",
    resolve: AuditEventType.POLICY_GRANT,
    callerArg: { setAgentPermissions: 5 },
  },
  {
    argv: ["auth", "list"],
    permission: "admin",
    call: "listIssuedTokens",
    callerArg: { listIssuedTokens: 1 },
  },
];

const DECLINED: Row[] = [
  { argv: ["secret", "delete", "secret://k"], permission: "revoke", call: "revokeSecret" },
  { argv: ["agent", "delete", "bot"], permission: "admin", call: "deleteAgent" },
  {
    argv: ["secret", "render", "approve", "secret://k", "--key", "secret://k", "--entry", "env"],
    permission: "admin",
    call: "setInjectionPolicy",
  },
];

const FIXTURE_PATH_TITLES = new Map([
  [KEY_PATH, "<key.pem>"],
  [CERT_PATH, "<cert.pem>"],
  [TEMPLATE_PATH, "<env.tmpl>"],
]);
const titled = (rows: Row[]): [string, Row][] =>
  rows.map((row) => [row.argv.map((arg) => FIXTURE_PATH_TITLES.get(arg) ?? arg).join(" "), row]);

describe("token permission map", () => {
  let spies: CliSpies;
  let stdoutWriteSpy: MockInstance;

  beforeEach(() => {
    vi.clearAllMocks();

    mockEngine.listSecrets.mockReturnValue([]);
    mockEngine.getSecretInfo.mockResolvedValue(INFO);
    mockEngine.getSecretValue.mockResolvedValue(new TextEncoder().encode("v"));
    mockEngine.createSecret.mockResolvedValue({ handle: "secret://k" });
    mockEngine.rotateSecret.mockResolvedValue(undefined);
    mockEngine.revokeSecret.mockResolvedValue({});
    mockEngine.getInjectionPolicy.mockResolvedValue({
      url_allowlist: [],
      command_allowlist: [],
      env_allowlist: [],
      host_allowlist: [],
      response_mode: "filtered",
      response_header_allowlist: [],
      network_isolation: false,
      fs_isolation: false,
      render: {
        entries: [ENV_ENTRY],
        approvals: [{ key: "sid-1", entry: "env", digest: ENV_DIGEST }],
      },
    });
    mockEngine.setInjectionPolicy.mockResolvedValue(undefined);
    mockEngine.getMcpServerConfig.mockResolvedValue({
      server_name: "srv",
      transport: "http",
      url: "https://mcp.example.com/mcp",
    });
    mockEngine.setMcpServerConfig.mockResolvedValue(undefined);
    mockEngine.deleteMcpServerConfig.mockResolvedValue(true);
    mockEngine.getConnectionConfig.mockResolvedValue({ database: { tls_mode: "require" } });
    mockEngine.setConnectionConfig.mockResolvedValue(undefined);
    mockEngine.deleteConnectionConfig.mockResolvedValue(true);
    mockEngine.listPolicies.mockReturnValue([POLICY]);
    mockEngine.grantPolicy.mockReturnValue(POLICY);
    mockEngine.revokePolicy.mockReturnValue(undefined);
    mockEngine.queryAudit.mockReturnValue([]);
    mockEngine.verifyAuditChain.mockReturnValue({
      valid: true,
      firstBrokenId: null,
      checked: 0,
      tail: null,
    });
    mockEngine.getAuditChainTail.mockReturnValue({
      format: "harpoc-audit-anchor/1",
      last_id: 1,
      row_hmac: "aa",
      timestamp: 0,
    });
    mockEngine.getOAuthTokenStatus.mockReturnValue({
      secret_id: "sid-1",
      provider: "github",
      has_access_token: true,
      access_token_expires_at: null,
      has_refresh_token: true,
      last_refreshed_at: null,
      refresh_status: "ok",
      token_endpoint_auth_method: "client_secret_post",
    });
    mockEngine.refreshOAuthToken.mockResolvedValue(2_000_000_000_000);
    mockEngine.updateCertificate.mockResolvedValue(CERT_STATUS);
    mockEngine.getCertificateStatus.mockReturnValue(CERT_STATUS);
    mockEngine.registerAgent.mockReturnValue(AGENT);
    mockEngine.getAgent.mockReturnValue(AGENT);
    mockEngine.listAgents.mockReturnValue([AGENT]);
    mockEngine.updateAgent.mockReturnValue(AGENT);
    mockEngine.deactivateAgent.mockReturnValue({ revoked_tokens: 0 });
    mockEngine.activateAgent.mockReturnValue(AGENT);
    mockEngine.deleteAgent.mockReturnValue({ revoked_tokens: 0, removed_grants: 0 });
    mockEngine.setAgentPermissions.mockReturnValue({
      policy: POLICY,
      gated_before: true,
      gated_after: true,
    });
    mockEngine.listIssuedTokens.mockReturnValue([]);
    mockEngine.verifyToken.mockReturnValue(tokenFixture());

    mockManager.importCertificate.mockResolvedValue({ handle: "secret://k", secretId: "sid-1" });
    mockManager.generateCsr.mockResolvedValue({
      handle: "secret://k",
      secretId: "sid-1",
      csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n",
    });
    mockManager.issueWithAcme.mockResolvedValue({
      handle: "secret://k",
      secretId: "sid-1",
      status: CERT_STATUS,
      accountKeyAlgorithm: "EC P-384",
    });
    mockManager.renewCertificate.mockResolvedValue(CERT_STATUS);
    mockManager.rekeyCertificate.mockResolvedValue({
      status: CERT_STATUS,
      accountKeyAlgorithm: "EC P-384",
    });

    mockResolveSecretValue.mockResolvedValue(new TextEncoder().encode("v"));
    mockPromptConfirm.mockReset();

    spies = spyCli();
    stdoutWriteSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  });

  afterEach(() => {
    spies.restore();
    stdoutWriteSpy.mockRestore();
  });

  describe.each(titled(ROWS))(
    "token permission map: %s",
    (_title, { argv, permission, call, resolve }) => {
      it(`refuses a token without '${permission}' before the engine call`, async () => {
        mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: [] }));
        await expect(run([...argv, "--token", "jwt-value"])).rejects.toThrow("process.exit");
        expect(spies.errorSpy).toHaveBeenCalledWith(
          expect.stringContaining(`Token lacks permission: ${permission}`),
        );
        expect(PROBES[call]).toHaveBeenCalledTimes(0);
      });

      it("writes the refusal's access.denied row once, under the command's path", async () => {
        mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: [] }));
        await expect(run([...argv, "--token", "jwt-value"])).rejects.toThrow("process.exit");
        expect(mockEngine.auditScopeRefusal.mock.calls).toEqual([
          [
            {
              principal_type: "agent",
              principal_id: "agent-1",
              token_id: "jti-1",
              token_expires_at: 2_000_000_000_000,
              interface: "cli",
            },
            commandPathOf(argv),
            "permission",
          ],
        ]);
      });

      it(`executes with '${permission}' scope`, async () => {
        mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: [permission] }));
        await run([...argv, "--token", "jwt-value"]);
        expect(PROBES[call]).toHaveBeenCalled();
        expect(mockPromptConfirm).toHaveBeenCalledTimes(0);
      });

      if (resolve !== undefined) {
        it("resolves the handle with the token's caller and the command's event type", async () => {
          mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: [permission] }));
          await run([...argv, "--token", "jwt-value"]);
          const caller = expect.objectContaining({
            principal_type: "agent",
            principal_id: "agent-1",
            interface: "cli",
          });
          if (resolve === "default") {
            expect(resolveSecretId).toHaveBeenCalledWith(mockEngine, "secret://k", caller);
          } else {
            expect(resolveSecretId).toHaveBeenCalledWith(mockEngine, "secret://k", caller, resolve);
          }
        });
      }
    },
  );

  describe.each(titled(ROWS.filter((row) => row.callerArg !== undefined)))(
    "token caller threading: %s",
    (_title, { argv, permission, callerArg }) => {
      it("passes the token's caller to every engine call the command makes", async () => {
        mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: [permission] }));
        await run([...argv, "--token", "jwt-value"]);
        const entries = Object.entries(callerArg ?? {}) as [keyof typeof mockEngine, number][];
        for (const [method, index] of entries) {
          const calls = mockEngine[method].mock.calls;
          expect(calls, method).toHaveLength(1);
          expect(calls[0]?.[index], method).toEqual(
            expect.objectContaining({
              principal_type: "agent",
              principal_id: "agent-1",
              interface: "cli",
            }),
          );
        }
      });
    },
  );

  describe.each(titled(DECLINED))(
    "without --confirm, a No: %s",
    (_title, { argv, permission, call }) => {
      it("asks once and deletes or approves nothing", async () => {
        mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: [permission] }));
        mockPromptConfirm.mockResolvedValueOnce(false);
        await run([...argv, "--token", "jwt-value"]);
        expect(mockPromptConfirm).toHaveBeenCalledTimes(1);
        expect(PROBES[call]).toHaveBeenCalledTimes(0);
      });
    },
  );

  // Outside the parity rows by design: `server start`'s hidden --token is the
  // stdio launch-token channel, not a scope-gated caller; `secret use` is
  // pinned in secret/use.test.ts. A new token-bearing command reds here.
  const OUTSIDE_PARITY = [
    ["server", "start"],
    ["secret", "use"],
  ];

  // Exhaustiveness over the shipped tree: buildProgram is program.ts's, the one
  // main.ts parses, so a token-bearing command registered without a row fails
  // here instead of ageing silently into an unpinned scope.
  it("pins every --token-bearing command the program registers", () => {
    const unpinned = tokenCommandPaths(buildProgram()).filter(
      (path) => !ROWS.some((row) => path.every((segment, i) => row.argv[i] === segment)),
    );
    const key = (path: string[]) => path.join(" ");
    expect(unpinned.map(key).sort()).toEqual(OUTSIDE_PARITY.map(key).sort());
  });
});
