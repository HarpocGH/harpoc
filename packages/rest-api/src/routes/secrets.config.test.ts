import { describe, it, expect, beforeEach } from "vitest";
import type { Hono } from "hono";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { HarpocEnv } from "../types.js";
import {
  AUTH,
  FULL_POLICY,
  buildSecretsApp,
  createMockEngine,
} from "./__fixtures__/secrets-app.js";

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
/** A delivering key's render field, and a slot's approval of its entry. */
const RENDER_ENTRY = {
  name: "env",
  host: "h1.example",
  port: 22,
  user: "deploy",
  path: "/srv/app/.env",
  host_keys: BOOTSTRAP_BLOCK.host_keys,
  template: "TOKEN={{secret://bot-token}}\n",
};
const KEY_RENDER = { entries: [RENDER_ENTRY], approvals: [] };
const SLOT_RENDER = {
  entries: [],
  approvals: [
    {
      key: "0193b1c2-0000-7000-8000-000000000001",
      entry: "env",
      digest: "7c6a834469ef5a6c2a4b422775e89bf38a601de3f618e3615c684734ca914b66",
    },
  ],
};

type ErrorBody = { error: string; message: string };
type DataBody = { data: unknown };
type DeletedBody = { data: { deleted: boolean } };

let app: Hono<HarpocEnv>;
let engine: ReturnType<typeof createMockEngine>;

beforeEach(() => {
  engine = createMockEngine();
  app = buildSecretsApp(engine);
});

describe("secret routes", () => {
  describe("injection-policy routes", () => {
    it("GET returns the policy", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "GET",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as DataBody;
      expect(body.data).toEqual({
        url_allowlist: [],
        command_allowlist: [],
        env_allowlist: [],
        host_allowlist: [],
        response_mode: "filtered",
        response_header_allowlist: [],
        network_isolation: false,
      });
    });

    it("PUT sets the policy", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify(FULL_POLICY),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call[0]).toBe("secret://test-key");
      expect((call[1] as { command_allowlist: string[] }).command_allowlist).toEqual(["gh"]);
      const policy = call[1] as { response_mode: string; response_header_allowlist: string[] };
      expect(policy.response_mode).toBe("status_only");
      expect(policy.response_header_allowlist).toEqual(["Content-Type"]);
    });

    it.each(Object.keys(FULL_POLICY))(
      "PUT omitting %s is a 400 naming the field, engine untouched",
      async (field) => {
        const partial = Object.fromEntries(
          Object.entries(FULL_POLICY).filter(([key]) => key !== field),
        );
        const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
          method: "PUT",
          headers: { ...AUTH, "content-type": "application/json" },
          body: JSON.stringify(partial),
        });
        expect(res.status).toBe(400);
        const body = (await res.json()) as { error: string; message: string };
        expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
        if (field === "response_mode") {
          expect(body.message).toContain(
            "response_mode: must be one of full, filtered, status_only",
          );
        } else {
          expect(body.message).toContain(`${field}: Invalid input: expected `);
          expect(body.message).toContain("received undefined");
        }
        expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
      },
    );

    it("PUT with an unknown key is a 400 naming it, engine untouched", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, fs_isolaton: true }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error: string; message: string };
      expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
      expect(body.message).toContain('Unrecognized key: "fs_isolaton"');
      expect(engine.setInjectionPolicy).toHaveBeenCalledTimes(0);
    });

    it("PUT forwards network_isolation: true to the engine", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, network_isolation: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect((call[1] as { network_isolation: boolean }).network_isolation).toBe(true);
    });

    it("PUT forwards fs_isolation: true to the engine", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, fs_isolation: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect((call[1] as { fs_isolation: boolean }).fs_isolation).toBe(true);
    });

    it("PUT rejects a non-boolean fs_isolation", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, fs_isolation: "yes" }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message: string };
      expect(body.message).toContain("fs_isolation:");
    });

    it("GET returns fs_isolation", async () => {
      engine.getInjectionPolicy.mockResolvedValueOnce({
        url_allowlist: [],
        command_allowlist: ["gh"],
        env_allowlist: [],
        host_allowlist: [],
        response_mode: "filtered",
        response_header_allowlist: [],
        network_isolation: false,
        fs_isolation: true,
      });
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "GET",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { data: { fs_isolation: boolean } };
      expect(body.data.fs_isolation).toBe(true);
    });

    it("PUT rejects a non-boolean network_isolation", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, network_isolation: "yes" }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message: string };
      expect(body.message).toContain("network_isolation:");
    });

    it("PUT rejects an invalid env var name", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, env_allowlist: ["1BAD"] }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message: string };
      expect(body.message).toContain("env_allowlist.0:");
    });

    it("PUT rejects an invalid response_mode", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, response_mode: "raw" }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message: string };
      expect(body.message).toContain("response_mode:");
    });

    it("PUT rejects an invalid response header name", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, response_header_allowlist: ["Bad: Header"] }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message: string };
      expect(body.message).toContain("response_header_allowlist.0:");
    });

    it("PUT passes the interpreter acknowledgement to the engine, not the policy", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, acknowledge_interpreters: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect((call[1] as Record<string, unknown>).acknowledge_interpreters).toBeUndefined();
      expect(call[2]).toEqual({ acknowledge_interpreters: true });
    });

    it("PUT defaults the interpreter acknowledgement to false", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify(FULL_POLICY),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call[2]).toEqual({ acknowledge_interpreters: false });
    });

    it("PUT rejects a non-boolean acknowledge_interpreters", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, acknowledge_interpreters: "yes" }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message: string };
      expect(body.message).toContain("acknowledge_interpreters:");
    });

    it("PUT maps an unacknowledged interpreter refusal to 400", async () => {
      engine.setInjectionPolicy.mockRejectedValueOnce(
        VaultError.interpreterNotAcknowledged(["python"]),
      );
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, command_allowlist: ["python"] }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as ErrorBody;
      expect(body.error).toBe(ErrorCode.INTERPRETER_NOT_ACKNOWLEDGED);
    });

    // smtp_recipient_allowlist / imap_read_only follow the same rule as
    // every other policy field — the PUT body is the whole policy, so each is
    // required and a body omitting one is a 400 naming it (the it.each
    // omission table above), never a silent reset to a default.
    it("PUT forwards smtp_recipient_allowlist to the engine", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          ...FULL_POLICY,
          smtp_recipient_allowlist: ["ops@example.com", "*@example.com"],
        }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect((call[1] as { smtp_recipient_allowlist: string[] }).smtp_recipient_allowlist).toEqual([
        "ops@example.com",
        "*@example.com",
      ]);
    });

    it("PUT forwards imap_read_only: true to the engine", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, imap_read_only: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect((call[1] as { imap_read_only: boolean }).imap_read_only).toBe(true);
    });

    it("PUT forwards strict_tree_exit: true to the engine", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, strict_tree_exit: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect((call[1] as { strict_tree_exit: boolean }).strict_tree_exit).toBe(true);
    });

    it("PUT forwards proxy: true to the engine in the whole policy", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, proxy: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call.slice(0, 3)).toEqual([
        "secret://test-key",
        { ...FULL_POLICY, proxy: true },
        { acknowledge_interpreters: false },
      ]);
    });

    it("PUT forwards ssh_agent_socket: true to the engine in the whole policy", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, ssh_agent_socket: true }),
      });
      expect(res.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call.slice(0, 3)).toEqual([
        "secret://test-key",
        { ...FULL_POLICY, ssh_agent_socket: true },
        { acknowledge_interpreters: false },
      ]);
    });

    it("PUT forwards pq_key_exchange: true to the engine in the whole policy and GET returns it", async () => {
      const put = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, pq_key_exchange: true }),
      });
      expect(put.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call.slice(0, 3)).toEqual([
        "secret://test-key",
        { ...FULL_POLICY, pq_key_exchange: true },
        { acknowledge_interpreters: false },
      ]);
      engine.getInjectionPolicy.mockResolvedValueOnce(call[1]);
      const get = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "GET",
        headers: AUTH,
      });
      expect(get.status).toBe(200);
      const body = (await get.json()) as { data: { pq_key_exchange: boolean } };
      expect(body.data.pq_key_exchange).toBe(true);
    });

    it("the round trip returns the local_dirs list", async () => {
      const dirs = ["/srv/out", "C:\\data"];
      const put = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, local_dirs: dirs }),
      });
      expect(put.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call.slice(0, 3)).toEqual([
        "secret://test-key",
        { ...FULL_POLICY, local_dirs: dirs },
        { acknowledge_interpreters: false },
      ]);
      engine.getInjectionPolicy.mockResolvedValueOnce(call[1]);
      const get = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "GET",
        headers: AUTH,
      });
      expect(get.status).toBe(200);
      const body = (await get.json()) as { data: { local_dirs: string[] } };
      expect(body.data.local_dirs).toEqual(dirs);
    });

    it("PUT stores a bootstrap block and GET returns it unchanged", async () => {
      const put = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ ...FULL_POLICY, ssh_bootstrap: BOOTSTRAP_BLOCK }),
      });
      expect(put.status).toBe(200);
      const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
      expect(call.slice(0, 3)).toEqual([
        "secret://test-key",
        { ...FULL_POLICY, ssh_bootstrap: BOOTSTRAP_BLOCK },
        { acknowledge_interpreters: false },
      ]);
      engine.getInjectionPolicy.mockResolvedValueOnce(call[1]);
      const get = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "GET",
        headers: AUTH,
      });
      expect(get.status).toBe(200);
      const body = (await get.json()) as { data: { ssh_bootstrap: unknown } };
      expect(body.data.ssh_bootstrap).toEqual(BOOTSTRAP_BLOCK);
    });

    it.each([
      ["a key's entries", KEY_RENDER],
      ["a slot's approvals", SLOT_RENDER],
    ])(
      "PUT stores render entries and approvals and GET returns them unchanged: %s",
      async (_case, render) => {
        const put = await app.request("/api/v1/secrets/test-key/injection-policy", {
          method: "PUT",
          headers: { ...AUTH, "content-type": "application/json" },
          body: JSON.stringify({ ...FULL_POLICY, render }),
        });
        expect(put.status).toBe(200);
        const call = engine.setInjectionPolicy.mock.calls[0] as unknown[];
        expect(call.slice(0, 3)).toEqual([
          "secret://test-key",
          { ...FULL_POLICY, render },
          { acknowledge_interpreters: false },
        ]);
        engine.getInjectionPolicy.mockResolvedValueOnce(call[1]);
        const get = await app.request("/api/v1/secrets/test-key/injection-policy", {
          method: "GET",
          headers: AUTH,
        });
        expect(get.status).toBe(200);
        const body = (await get.json()) as { data: { render: unknown } };
        expect(body.data.render).toEqual(render);
      },
    );

    it("PUT rejects a malformed recipient pattern with SCHEMA_VALIDATION_ERROR", async () => {
      const res = await app.request("/api/v1/secrets/test-key/injection-policy", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          ...FULL_POLICY,
          smtp_recipient_allowlist: ["not-a-valid-pattern"],
        }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as ErrorBody;
      expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
      expect(body.message).toContain("smtp_recipient_allowlist.0:");
    });
  });

  describe("mcp-server config routes", () => {
    it("GET returns null when no config is set", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "GET",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as DataBody;
      expect(body.data).toBeNull();
    });

    it("PUT sets a stdio config", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          server_name: "github-mcp",
          transport: "stdio",
          command: "node",
          args: ["server.js"],
          env_var: "GITHUB_TOKEN",
        }),
      });
      expect(res.status).toBe(200);
      const call = engine.setMcpServerConfig.mock.calls[0] as unknown[];
      expect(call[0]).toBe("secret://test-key");
      expect((call[1] as { server_name: string }).server_name).toBe("github-mcp");
    });

    it("PUT carries an explicit protocol through to the engine", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          server_name: "remote",
          transport: "http",
          url: "https://mcp.example.com/mcp",
          protocol: "2026-07-28",
        }),
      });
      expect(res.status).toBe(200);
      const call = engine.setMcpServerConfig.mock.calls[0] as unknown[];
      expect(call[0]).toBe("secret://test-key");
      expect(call[1]).toMatchObject({ protocol: "2026-07-28" });
    });

    it("PUT without protocol reaches the engine with the default revision", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          server_name: "remote",
          transport: "http",
          url: "https://mcp.example.com/mcp",
        }),
      });
      expect(res.status).toBe(200);
      const call = engine.setMcpServerConfig.mock.calls[0] as unknown[];
      expect(call[0]).toBe("secret://test-key");
      expect(call[1]).toMatchObject({ protocol: "2025-11-25" });
    });

    it("PUT rejects a stdio config without env_var", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          server_name: "github-mcp",
          transport: "stdio",
          command: "node",
        }),
      });
      expect(res.status).toBe(400);
    });

    it("PUT rejects an http config without url", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ server_name: "remote", transport: "http" }),
      });
      expect(res.status).toBe(400);
    });

    it("DELETE removes the config", async () => {
      const res = await app.request("/api/v1/secrets/test-key/mcp-server", {
        method: "DELETE",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as DeletedBody;
      expect(body.data.deleted).toBe(true);
      expect(engine.deleteMcpServerConfig).toHaveBeenCalledWith(
        "secret://test-key",
        expect.objectContaining({ principal_id: "test-agent" }),
      );
    });
  });

  describe("connection-config routes", () => {
    it("GET returns null when no config is set", async () => {
      const res = await app.request("/api/v1/secrets/test-key/connection-config", {
        method: "GET",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as DataBody;
      expect(body.data).toBeNull();
    });

    it("PUT sets a database + ssh config", async () => {
      const res = await app.request("/api/v1/secrets/test-key/connection-config", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          database: { tls_mode: "require" },
          ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAA"] },
        }),
      });
      expect(res.status).toBe(200);
      const call = engine.setConnectionConfig.mock.calls[0] as unknown[];
      expect(call[0]).toBe("secret://test-key");
    });

    // The mail, git and http groups on the
    // interface the reference documents — each PUT's parsed config reaches
    // setConnectionConfig whole.
    const CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIFakeCa\n-----END CERTIFICATE-----\n";

    it.each([
      ["mail, a pinned CA", { mail: { tls: { ca: CA_PEM } } }],
      ["mail, the plaintext opt-out", { mail: { tls: false } }],
      ["git", { git: { ca_pem: CA_PEM } }],
      ["http", { http: { ca_pem: CA_PEM } }],
    ])("PUT sets the %s group, reaching setConnectionConfig whole", async (_group, config) => {
      const res = await app.request("/api/v1/secrets/test-key/connection-config", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify(config),
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toStrictEqual({ data: { updated: true } });
      expect(engine.setConnectionConfig).toHaveBeenCalledTimes(1);
      const call = engine.setConnectionConfig.mock.calls[0] as unknown[];
      expect(call[0]).toBe("secret://test-key");
      expect(call[1]).toStrictEqual(config);
    });

    it("PUT rejects an empty config", async () => {
      const res = await app.request("/api/v1/secrets/test-key/connection-config", {
        method: "PUT",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({}),
      });
      expect(res.status).toBe(400);
    });

    it("DELETE removes the config", async () => {
      const res = await app.request("/api/v1/secrets/test-key/connection-config", {
        method: "DELETE",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as DeletedBody;
      expect(body.data.deleted).toBe(true);
      expect(engine.deleteConnectionConfig).toHaveBeenCalledWith(
        "secret://test-key",
        expect.objectContaining({ principal_id: "test-agent" }),
      );
    });
  });
});
