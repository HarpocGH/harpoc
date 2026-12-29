import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import { createApp } from "../app.js";
import { silenceAuditLines } from "@harpoc/test-utils";

silenceAuditLines();

const MOCK_TOKEN: VaultApiToken = {
  sub: "test-agent",
  vault_id: "vault-1",
  scope: ["list", "read", "create", "rotate", "revoke", "use", "admin"],
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 3600,
  jti: "jti-1",
  principal_type: "agent",
};

const PRIVATE_KEY_PEM =
  "-----BEGIN PRIVATE KEY-----\nMIIFakePrivateKey\n-----END PRIVATE KEY-----\n";
const CERTIFICATE_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIFakeCertificate\n-----END CERTIFICATE-----\n";

const FULL_POLICY = {
  url_allowlist: ["https://api.github.com/*"],
  command_allowlist: ["gh"],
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
const BOOTSTRAP_HOST_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx";
const BOOTSTRAP_KEY =
  "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=";

function createMockEngine() {
  const policy = {
    id: "p1",
    secret_id: "uuid-1",
    principal_type: "agent",
    principal_id: "a1",
    permissions: ["read"],
    created_at: Date.now(),
    expires_at: null,
    created_by: "test-agent",
  };
  const agent = {
    id: "agent-1",
    name: "bot",
    description: null,
    owner: null,
    status: "active",
    created_at: Date.now(),
    updated_at: Date.now(),
  };
  return {
    getState: vi.fn().mockReturnValue("unlocked"),
    verifyToken: vi.fn().mockReturnValue(MOCK_TOKEN),
    resolveSecretId: vi.fn().mockResolvedValue("uuid-1"),
    updateCertificate: vi.fn().mockResolvedValue(undefined),
    getCertificateStatus: vi.fn().mockReturnValue({ secret_id: "uuid-1" }),
    createSecret: vi.fn().mockResolvedValue({
      handle: "secret://k",
      status: "created",
      message: "Secret created",
    }),
    rotateSecret: vi.fn().mockResolvedValue(undefined),
    useSecret: vi.fn().mockResolvedValue({ type: "http", status: 200, headers: {}, body: "" }),
    setInjectionPolicy: vi.fn().mockResolvedValue(undefined),
    setMcpServerConfig: vi.fn().mockResolvedValue(undefined),
    setConnectionConfig: vi.fn().mockResolvedValue(undefined),
    grantPolicy: vi.fn().mockReturnValue(policy),
    registerAgent: vi.fn().mockReturnValue(agent),
    getAgent: vi.fn().mockReturnValue(agent),
    updateAgent: vi.fn().mockReturnValue(agent),
    setAgentPermissions: vi
      .fn()
      .mockResolvedValue({ policy, gated_before: true, gated_after: true }),
  };
}

function createMockCertManager() {
  return {
    importCertificate: vi.fn().mockResolvedValue({ handle: "secret://c", secretId: "uuid-c" }),
    generateCsr: vi.fn().mockResolvedValue({
      handle: "secret://c",
      secretId: "uuid-c",
      csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----\n",
    }),
    renewCertificate: vi.fn(),
  };
}

function createMockOAuthManager() {
  return {
    startClientCredentials: vi.fn().mockResolvedValue({
      handle: "secret://gh-app",
      status: "authorized",
      message: "Client credentials flow completed for github",
    }),
    startDeviceCode: vi.fn(),
    startAuthorizationCodeDeferred: vi.fn(),
  };
}

// Every JSON-body route, with a body its schema accepts: the control proves
// the sample is valid, the case proves the stray key alone is what 400s.
const BODY_ROUTES: Array<[string, string, string, Record<string, unknown>]> = [
  ["POST", "/api/v1/secrets", "create", { name: "k", type: "api_key" }],
  ["POST", "/api/v1/secrets/k/rotate", "rotate", { value: "aGVsbG8=" }],
  [
    "POST",
    "/api/v1/secrets/k/use",
    "use",
    {
      action: {
        type: "http",
        method: "GET",
        url: "https://api.example.com/x",
        injection: { type: "bearer" },
      },
    },
  ],
  ["PUT", "/api/v1/secrets/k/injection-policy", "injection-policy", FULL_POLICY],
  [
    "PUT",
    "/api/v1/secrets/k/mcp-server",
    "mcp-server",
    {
      server_name: "docs",
      transport: "http",
      url: "https://mcp.example.com/mcp",
    },
  ],
  [
    "PUT",
    "/api/v1/secrets/k/connection-config",
    "connection-config",
    {
      ssh: {
        known_hosts: ["example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV4YW1wbGVrZXk"],
      },
    },
  ],
  [
    "POST",
    "/api/v1/secrets/k/policies",
    "policies",
    { principal_type: "agent", principal_id: "a1", permissions: ["read"] },
  ],
  ["POST", "/api/v1/agents", "agents", { name: "bot" }],
  ["PUT", "/api/v1/agents/bot", "agents/:name", { description: "d" }],
  ["PUT", "/api/v1/agents/bot/secrets/k/permissions", "permissions", { permissions: ["read"] }],
  [
    "POST",
    "/api/v1/certificates/import",
    "certificates/import",
    {
      name: "c",
      private_key_pem: PRIVATE_KEY_PEM,
      certificate_pem: CERTIFICATE_PEM,
    },
  ],
  ["POST", "/api/v1/certificates/csr", "certificates/csr", { name: "c", subject: "example.com" }],
  [
    "POST",
    "/api/v1/certificates/test-key/attach",
    "certificates/attach",
    { certificate_pem: CERTIFICATE_PEM },
  ],
  [
    "POST",
    "/api/v1/oauth/authorize",
    "oauth/authorize",
    {
      name: "gh",
      provider: "github",
      grant_type: "client_credentials",
      client_id: "id",
      client_secret: "s",
    },
  ],
];

// The route file each row's handler lives in (a path does not name it:
// `/api/v1/secrets/k/policies` is policies.ts).
const BODY_ROUTE_FILE: Record<string, string> = {
  create: "secrets.ts",
  rotate: "secrets.ts",
  use: "secrets.ts",
  "injection-policy": "secrets.ts",
  "mcp-server": "secrets.ts",
  "connection-config": "secrets.ts",
  policies: "policies.ts",
  agents: "agents.ts",
  "agents/:name": "agents.ts",
  permissions: "agents.ts",
  "certificates/import": "certificates.ts",
  "certificates/csr": "certificates.ts",
  "certificates/attach": "certificates.ts",
  "oauth/authorize": "oauth.ts",
};
const ROUTES_DIR = new URL(".", import.meta.url);

function build() {
  const engine = createMockEngine();
  const app = createApp(engine as never, {
    certManager: createMockCertManager() as never,
    oauthManager: createMockOAuthManager() as never,
  });
  return { app, engine };
}

function send(app: ReturnType<typeof build>["app"], method: string, path: string, body: unknown) {
  return app.request(path, {
    method,
    headers: {
      host: "localhost",
      authorization: "Bearer valid-jwt",
      "content-type": "application/json",
    },
    body: JSON.stringify(body),
  });
}

describe("every JSON-body route refuses an unknown key", () => {
  it.each(BODY_ROUTES)(
    "%s %s: a stray key is a 400 naming it",
    async (method, path, _label, body) => {
      const { app } = build();
      const res = await send(app, method, path, { ...body, extra: 1 });
      expect(res.status).toBe(400);
      const json = (await res.json()) as { error: string; message: string };
      expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
      expect(json.message).toContain('Unrecognized key: "extra"');
    },
  );

  it.each(BODY_ROUTES)(
    "%s %s: the control body without the key succeeds",
    async (method, path, _label, body) => {
      const { app } = build();
      const res = await send(app, method, path, body);
      expect(res.status).toBeLessThan(400);
    },
  );
});

describe("the injection-policy PUT requires local_dirs", () => {
  it("a PUT without local_dirs is 400 SCHEMA_VALIDATION_ERROR", async () => {
    const { app, engine } = build();
    const partial = Object.fromEntries(
      Object.entries(FULL_POLICY).filter(([key]) => key !== "local_dirs"),
    );
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", partial);
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toMatch(/^local_dirs: /);
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it("a PUT that sends sftp_local_dirs is 400 for the unknown key", async () => {
    const { app, engine } = build();
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", {
      ...FULL_POLICY,
      sftp_local_dirs: ["/srv/out"],
    });
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toBe('<root>: Unrecognized key: "sftp_local_dirs"');
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("the injection-policy PUT requires ssh_bootstrap", () => {
  it("a PUT without ssh_bootstrap is 400 SCHEMA_VALIDATION_ERROR naming it", async () => {
    const { app, engine } = build();
    const partial = Object.fromEntries(
      Object.entries(FULL_POLICY).filter(([key]) => key !== "ssh_bootstrap"),
    );
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", partial);
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toBe("ssh_bootstrap: Invalid input: expected object, received undefined");
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it("a block without port is 400 SCHEMA_VALIDATION_ERROR naming the port", async () => {
    const { app, engine } = build();
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", {
      ...FULL_POLICY,
      ssh_bootstrap: {
        host: "h1.example",
        user: "ubuntu",
        host_keys: [BOOTSTRAP_HOST_KEY],
        install_keys: [BOOTSTRAP_KEY],
        sudoers: false,
      },
    });
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toBe(
      "ssh_bootstrap.port: Invalid input: expected number, received undefined",
    );
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("the injection-policy PUT requires render", () => {
  it("a PUT without render is 400 SCHEMA_VALIDATION_ERROR naming it", async () => {
    const { app, engine } = build();
    const partial = Object.fromEntries(
      Object.entries(FULL_POLICY).filter(([key]) => key !== "render"),
    );
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", partial);
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toBe("render: Invalid input: expected object, received undefined");
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it("an entry without port is 400 SCHEMA_VALIDATION_ERROR naming the port", async () => {
    const { app, engine } = build();
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", {
      ...FULL_POLICY,
      render: {
        entries: [
          {
            name: "env",
            host: "h1.example",
            user: "deploy",
            path: "/srv/app/.env",
            host_keys: [BOOTSTRAP_HOST_KEY],
            template: "TOKEN={{secret://bot-token}}\n",
          },
        ],
        approvals: [],
      },
    });
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toBe(
      "render.entries.0.port: Invalid input: expected number, received undefined",
    );
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("the injection-policy PUT requires kept_response_headers and proxy_path_prefix", () => {
  it.each([
    [
      "kept_response_headers",
      "kept_response_headers: Invalid input: expected array, received undefined",
    ],
    ["proxy_path_prefix", "proxy_path_prefix: Invalid input: expected string, received undefined"],
  ])("a PUT without %s is 400 SCHEMA_VALIDATION_ERROR naming it", async (field, message) => {
    const { app, engine } = build();
    const partial = Object.fromEntries(
      Object.entries(FULL_POLICY).filter(([key]) => key !== field),
    );
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", partial);
    expect(res.status).toBe(400);
    const json = (await res.json()) as { error: string; message: string };
    expect(json.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(json.message).toBe(message);
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it("a PUT with both hands them to the engine, the entries in lower case", async () => {
    const { app, engine } = build();
    const res = await send(app, "PUT", "/api/v1/secrets/k/injection-policy", {
      ...FULL_POLICY,
      kept_response_headers: ["X-RateLimit-*"],
      proxy_path_prefix: "bot",
    });
    expect(res.status).toBe(200);
    expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(1);
    const policy = engine.setInjectionPolicy.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(policy["kept_response_headers"]).toEqual(["x-ratelimit-*"]);
    expect(policy["proxy_path_prefix"]).toBe("bot");
  });
});

describe("the body-route inventory is complete", () => {
  it("holds one row per readJsonBody call site in every route file", () => {
    const files = readdirSync(ROUTES_DIR).filter(
      (f) => f.endsWith(".ts") && !f.endsWith(".test.ts"),
    );
    const callSites = Object.fromEntries(
      files.map((f) => [
        f,
        (readFileSync(new URL(f, ROUTES_DIR), "utf8").match(/\breadJsonBody\(/g) ?? []).length,
      ]),
    );
    const rows = Object.fromEntries(
      files.map((f) => [
        f,
        BODY_ROUTES.filter(([, , label]) => BODY_ROUTE_FILE[label] === f).length,
      ]),
    );
    expect(rows).toEqual(callSites);
    expect(Object.values(rows).reduce((a, b) => a + b, 0)).toBe(BODY_ROUTES.length);
  });

  it("sends each row to a route the app registers under its method", () => {
    const { app } = build();
    const registered = app.routes.filter((r) => r.method !== "ALL");
    for (const [method, path] of BODY_ROUTES) {
      const hit = registered.some(
        (r) =>
          r.method === method && new RegExp(`^${r.path.replace(/:[^/]+/g, "[^/]+")}$`).test(path),
      );
      expect(hit, `${method} ${path}`).toBe(true);
    }
  });
});
