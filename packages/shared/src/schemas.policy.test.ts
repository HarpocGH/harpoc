import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  accessPolicyInputSchema,
  connectionConfigSchema,
  injectionPolicyInputSchema,
  injectionPolicySchema,
  keptResponseHeadersSchema,
  proxyPathPrefixSchema,
  setInjectionPolicyRequestSchema,
} from "./schemas.js";
import { renderSchemaIssues } from "./schema-issues.js";
import type { InjectionPolicy, SetInjectionPolicyRequest } from "./schemas.js";

// ---------------------------------------------------------------------------
// injectionPolicyInputSchema
// ---------------------------------------------------------------------------

describe("injectionPolicyInputSchema", () => {
  it("defaults all allowlists to empty arrays and response_mode to filtered", () => {
    const result = injectionPolicyInputSchema.parse({});
    expect(result).toEqual({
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
    });
  });

  it("the input schema defaults the field to an empty list", () => {
    expect(injectionPolicyInputSchema.parse({}).local_dirs).toEqual([]);
  });

  it("refuses the old key sftp_local_dirs, naming it", () => {
    const parsed = injectionPolicyInputSchema.safeParse({ sftp_local_dirs: ["/srv/a"] });
    expect(parsed.success ? "" : renderSchemaIssues(parsed.error)).toBe(
      '<root>: Unrecognized key: "sftp_local_dirs"',
    );
  });

  it("ssh_agent_socket defaults to false, round-trips true and refuses a non-boolean", () => {
    expect(injectionPolicyInputSchema.parse({}).ssh_agent_socket).toBe(false);
    const enabled = injectionPolicyInputSchema.parse({ ssh_agent_socket: true });
    expect(enabled.ssh_agent_socket).toBe(true);
    expect(
      injectionPolicyInputSchema.parse(JSON.parse(JSON.stringify(enabled))).ssh_agent_socket,
    ).toBe(true);
    expect(injectionPolicyInputSchema.safeParse({ ssh_agent_socket: "yes" }).success).toBe(false);
    expect(injectionPolicyInputSchema.safeParse({ ssh_agent_socket: 1 }).success).toBe(false);
  });

  it("proxy defaults to false, round-trips true and refuses a non-boolean", () => {
    expect(injectionPolicyInputSchema.parse({}).proxy).toBe(false);
    const enabled = injectionPolicyInputSchema.parse({ proxy: true });
    expect(enabled.proxy).toBe(true);
    expect(injectionPolicyInputSchema.parse(JSON.parse(JSON.stringify(enabled))).proxy).toBe(true);
    expect(injectionPolicyInputSchema.safeParse({ proxy: "yes" }).success).toBe(false);
    expect(injectionPolicyInputSchema.safeParse({ proxy: 1 }).success).toBe(false);
  });

  it("pq_key_exchange defaults to false, round-trips true and refuses a non-boolean", () => {
    expect(injectionPolicyInputSchema.parse({}).pq_key_exchange).toBe(false);
    const enabled = injectionPolicyInputSchema.parse({ pq_key_exchange: true });
    expect(enabled.pq_key_exchange).toBe(true);
    expect(
      injectionPolicyInputSchema.parse(JSON.parse(JSON.stringify(enabled))).pq_key_exchange,
    ).toBe(true);
    expect(injectionPolicyInputSchema.safeParse({ pq_key_exchange: "yes" }).success).toBe(false);
    expect(injectionPolicyInputSchema.safeParse({ pq_key_exchange: 1 }).success).toBe(false);
  });

  it("round-trips network_isolation true", () => {
    const enabled = injectionPolicyInputSchema.parse({ network_isolation: true });
    expect(enabled.network_isolation).toBe(true);
    expect(
      injectionPolicyInputSchema.parse(JSON.parse(JSON.stringify(enabled))).network_isolation,
    ).toBe(true);
  });

  it("accepts a legacy body without network_isolation (REST back-compat)", () => {
    const result = injectionPolicyInputSchema.parse({
      url_allowlist: ["https://api.github.com/*"],
      response_mode: "status_only",
    });
    expect(result.network_isolation).toBe(false);
    expect(result.response_mode).toBe("status_only");
  });

  it("rejects a non-boolean network_isolation", () => {
    expect(() => injectionPolicyInputSchema.parse({ network_isolation: "yes" })).toThrow();
    expect(() => injectionPolicyInputSchema.parse({ network_isolation: 1 })).toThrow();
  });

  it("fs_isolation accepts explicit true", () => {
    expect(injectionPolicyInputSchema.parse({ fs_isolation: true }).fs_isolation).toBe(true);
  });

  it("accepts populated allowlists", () => {
    const result = injectionPolicyInputSchema.parse({
      url_allowlist: ["https://api.github.com/*"],
      command_allowlist: ["gh", "/usr/bin/git"],
      env_allowlist: ["PATH", "HOME"],
    });
    expect(result.command_allowlist).toEqual(["gh", "/usr/bin/git"]);
  });

  it("rejects an invalid env var name in env_allowlist", () => {
    expect(() => injectionPolicyInputSchema.parse({ env_allowlist: ["has-dash"] })).toThrow();
  });

  it("rejects an empty command allowlist entry", () => {
    expect(() => injectionPolicyInputSchema.parse({ command_allowlist: [""] })).toThrow();
  });

  it("accepts response_mode and response_header_allowlist", () => {
    const result = injectionPolicyInputSchema.parse({
      response_mode: "status_only",
      response_header_allowlist: ["Content-Type", "X-Request-Id"],
    });
    expect(result.response_mode).toBe("status_only");
    expect(result.response_header_allowlist).toEqual(["Content-Type", "X-Request-Id"]);
  });

  it("rejects an invalid response_mode", () => {
    expect(() => injectionPolicyInputSchema.parse({ response_mode: "raw" })).toThrow();
  });

  it("rejects invalid response header names", () => {
    expect(() =>
      injectionPolicyInputSchema.parse({ response_header_allowlist: ["Bad: Header"] }),
    ).toThrow();
    expect(() =>
      injectionPolicyInputSchema.parse({ response_header_allowlist: ["x\r\ny"] }),
    ).toThrow();
    expect(() => injectionPolicyInputSchema.parse({ response_header_allowlist: [""] })).toThrow();
  });

  it("refuses __proto__ in env_allowlist and in response_header_allowlist, naming the entry", () => {
    const env = injectionPolicyInputSchema.safeParse({ env_allowlist: ["PATH", "__proto__"] });
    expect(env.success ? "" : renderSchemaIssues(env.error)).toBe(
      "env_allowlist.1: Invalid environment variable name",
    );
    const headers = injectionPolicyInputSchema.safeParse({
      response_header_allowlist: ["__proto__"],
    });
    expect(headers.success ? "" : renderSchemaIssues(headers.error)).toBe(
      "response_header_allowlist.0: Invalid header name characters",
    );
  });

  it("accepts constructor, prototype, __PROTO__, __proto__x and x__proto__ in both lists (control)", () => {
    const names = ["constructor", "prototype", "__PROTO__", "__proto__x", "x__proto__"];
    const parsed = injectionPolicyInputSchema.parse({
      env_allowlist: names,
      response_header_allowlist: names,
    });
    expect(parsed.env_allowlist).toEqual(names);
    expect(parsed.response_header_allowlist).toEqual(names);
  });

  it("refuses an unknown key, naming it (strict)", () => {
    const parsed = injectionPolicyInputSchema.safeParse({ network_isolaton: true });
    expect(parsed.success).toBe(false);
    if (!parsed.success) {
      expect(parsed.error.issues[0]?.message).toBe('Unrecognized key: "network_isolaton"');
    }
  });

  it("refuses a recipient pattern longer than 320 characters", () => {
    const at320 = `${"a".repeat(308)}@example.com`;
    expect(
      injectionPolicyInputSchema.safeParse({ smtp_recipient_allowlist: [at320] }).success,
    ).toBe(true);
    expect(
      injectionPolicyInputSchema.safeParse({ smtp_recipient_allowlist: [`a${at320}`] }).success,
    ).toBe(false);
  });
});

describe("injectionPolicySchema (the stored-blob shape)", () => {
  const complete = {
    url_allowlist: ["https://api.example.com/*"],
    command_allowlist: ["/usr/bin/gh"],
    env_allowlist: ["HOME"],
    host_allowlist: ["db.example.com:5432"],
    response_mode: "filtered",
    response_header_allowlist: ["content-type"],
    network_isolation: false,
    fs_isolation: true,
    smtp_recipient_allowlist: ["*@example.com"],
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

  it("accepts a complete policy unchanged", () => {
    expect(injectionPolicySchema.parse(complete)).toEqual(complete);
  });

  it("refuses a missing key, naming it", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { strict_tree_exit: _dropped, ...partial } = complete;
    const result = injectionPolicySchema.safeParse(partial);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.path.join("."))).toContain("strict_tree_exit");
    }
  });

  it("refuses a missing proxy, naming it — the read-side default lives in core, never here", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { proxy: _dropped, ...partial } = complete;
    const result = injectionPolicySchema.safeParse(partial);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.path.join("."))).toEqual(["proxy"]);
    }
  });

  it("refuses a missing ssh_agent_socket, naming it — the read-side default lives in core, never here", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { ssh_agent_socket: _dropped, ...partial } = complete;
    const result = injectionPolicySchema.safeParse(partial);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.path.join("."))).toEqual(["ssh_agent_socket"]);
    }
  });

  it("refuses a missing ssh_bootstrap, naming it — the read-side default lives in core, never here", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { ssh_bootstrap: _dropped, ...partial } = complete;
    const result = injectionPolicySchema.safeParse(partial);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.path.join("."))).toEqual(["ssh_bootstrap"]);
    }
  });

  it("refuses a missing render, naming it — the read-side default lives in core, never here", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { render: _dropped, ...partial } = complete;
    const result = injectionPolicySchema.safeParse(partial);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.path.join("."))).toEqual(["render"]);
    }
  });

  it("refuses a missing pq_key_exchange, naming it — the read-side default lives in core, never here", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { pq_key_exchange: _dropped, ...partial } = complete;
    const result = injectionPolicySchema.safeParse(partial);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.path.join("."))).toEqual(["pq_key_exchange"]);
    }
  });

  it("refuses an unknown key (strict)", () => {
    expect(injectionPolicySchema.safeParse({ ...complete, extra: 1 }).success).toBe(false);
  });

  it("refuses the old key sftp_local_dirs beside local_dirs — the alias lives in core, never here", () => {
    const result = injectionPolicySchema.safeParse({ ...complete, sftp_local_dirs: ["/srv/a"] });
    expect(result.success ? "" : renderSchemaIssues(result.error)).toBe(
      '<root>: Unrecognized key: "sftp_local_dirs"',
    );
  });

  it("applies no defaults — an empty object is nineteen misses", () => {
    const result = injectionPolicySchema.safeParse({});
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues).toHaveLength(19);
  });

  it.each(["/srv/out", "/", "C:\\data", "c:/data/out"])("accepts the local directory %j", (dir) => {
    expect(injectionPolicySchema.safeParse({ ...complete, local_dirs: [dir] }).success).toBe(true);
  });

  it.each([
    "",
    "out",
    "./out",
    "C:out",
    "\\\\server\\share",
    "//server/share",
    "/\\server/share",
    "/srv/\u0000x",
  ])("refuses the local directory %j", (dir) => {
    expect(injectionPolicySchema.safeParse({ ...complete, local_dirs: [dir] }).success).toBe(false);
  });

  it("refuses a local directory longer than 4096 characters", () => {
    const at4096 = `/${"d".repeat(4095)}`;
    expect(injectionPolicySchema.safeParse({ ...complete, local_dirs: [at4096] }).success).toBe(
      true,
    );
    expect(
      injectionPolicySchema.safeParse({ ...complete, local_dirs: [`${at4096}d`] }).success,
    ).toBe(false);
  });

  it("refuses more than 100 local directories", () => {
    const dirs = Array.from({ length: 101 }, (_, i) => `/srv/out${String(i)}`);
    expect(
      injectionPolicySchema.safeParse({ ...complete, local_dirs: dirs.slice(0, 100) }).success,
    ).toBe(true);
    expect(injectionPolicySchema.safeParse({ ...complete, local_dirs: dirs }).success).toBe(false);
  });

  it("shares the field validators with the input schema", () => {
    expect(
      injectionPolicySchema.safeParse({ ...complete, smtp_recipient_allowlist: ["*@*"] }).success,
    ).toBe(false);
    expect(injectionPolicySchema.safeParse({ ...complete, env_allowlist: ["1BAD"] }).success).toBe(
      false,
    );
    expect(Object.keys(injectionPolicySchema.shape)).toEqual(
      Object.keys(injectionPolicyInputSchema.shape),
    );
  });

  it("compile-time pin: InjectionPolicy is the input schema's output shape", () => {
    type Equal<A, B> =
      (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
    const identical: Equal<InjectionPolicy, z.output<typeof injectionPolicyInputSchema>> = true;
    expect(identical).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// setInjectionPolicyRequestSchema
// ---------------------------------------------------------------------------

describe("setInjectionPolicyRequestSchema", () => {
  const complete = {
    url_allowlist: ["https://api.github.com/*"],
    command_allowlist: ["gh"],
    env_allowlist: ["HOME"],
    host_allowlist: ["db.internal:5432"],
    response_mode: "filtered",
    response_header_allowlist: ["Content-Type"],
    network_isolation: false,
    fs_isolation: false,
    smtp_recipient_allowlist: ["*@corp.example"],
    imap_read_only: false,
    strict_tree_exit: false,
    proxy: false,
    ssh_agent_socket: false,
    local_dirs: ["/srv/out"],
    ssh_bootstrap: null,
    render: { entries: [], approvals: [] },
    kept_response_headers: [],
    proxy_path_prefix: null,
    pq_key_exchange: false,
  };

  it("is the stored policy shape plus the acknowledgement flag (key-set pin)", () => {
    expect(Object.keys(setInjectionPolicyRequestSchema.shape)).toEqual([
      ...Object.keys(injectionPolicySchema.shape),
      "acknowledge_interpreters",
    ]);
  });

  it.each(Object.keys(injectionPolicySchema.shape))(
    "refuses a body omitting %s, naming the field",
    (field) => {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { [field]: _omitted, ...partial } = complete as Record<string, unknown>;
      const result = setInjectionPolicyRequestSchema.safeParse(partial);
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.issues.map((i) => i.path.join("."))).toContain(field);
      }
    },
  );

  it("requires proxy on the wire — a body without it is refused naming proxy alone", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { proxy: _omitted, ...elevenFields } = complete;
    const wire = setInjectionPolicyRequestSchema.safeParse(elevenFields);
    expect(wire.success).toBe(false);
    if (!wire.success) expect(wire.error.issues.map((i) => i.path.join("."))).toEqual(["proxy"]);
  });

  it("requires ssh_agent_socket on the wire — a body without it is refused naming ssh_agent_socket alone", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { ssh_agent_socket: _omitted, ...twelveFields } = complete;
    const wire = setInjectionPolicyRequestSchema.safeParse(twelveFields);
    expect(wire.success).toBe(false);
    if (!wire.success) {
      expect(wire.error.issues.map((i) => i.path.join("."))).toEqual(["ssh_agent_socket"]);
    }
  });

  it("requires ssh_bootstrap on the wire — a body without it is refused naming ssh_bootstrap alone", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { ssh_bootstrap: _omitted, ...fourteenFields } = complete;
    const wire = setInjectionPolicyRequestSchema.safeParse(fourteenFields);
    expect(wire.success).toBe(false);
    if (!wire.success) {
      expect(wire.error.issues.map((i) => i.path.join("."))).toEqual(["ssh_bootstrap"]);
    }
  });

  it("requires render on the wire — a body without it is refused naming render alone", () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { render: _omitted, ...fifteenFields } = complete;
    const wire = setInjectionPolicyRequestSchema.safeParse(fifteenFields);
    expect(wire.success).toBe(false);
    if (!wire.success) {
      expect(wire.error.issues.map((i) => i.path.join("."))).toEqual(["render"]);
    }
  });

  it.each(["kept_response_headers", "proxy_path_prefix", "pq_key_exchange"])(
    "requires %s on the wire — a body without it is refused naming it alone",
    (field) => {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { [field]: _omitted, ...eighteenFields } = complete as Record<string, unknown>;
      const wire = setInjectionPolicyRequestSchema.safeParse(eighteenFields);
      expect(wire.success).toBe(false);
      if (!wire.success) expect(wire.error.issues.map((i) => i.path.join("."))).toEqual([field]);
    },
  );

  it("refuses an unknown key (strict — inherited from injectionPolicySchema through .extend)", () => {
    const result = setInjectionPolicyRequestSchema.safeParse({
      ...complete,
      fs_isolaton: true,
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues[0]?.message).toContain('Unrecognized key: "fs_isolaton"');
    }
  });

  it("refuses the old key sftp_local_dirs, naming it", () => {
    const result = setInjectionPolicyRequestSchema.safeParse({
      ...complete,
      sftp_local_dirs: ["/srv/a"],
    });
    expect(result.success ? "" : renderSchemaIssues(result.error)).toBe(
      '<root>: Unrecognized key: "sftp_local_dirs"',
    );
  });

  it("acknowledge_interpreters is optional and defaults to false", () => {
    const result = setInjectionPolicyRequestSchema.parse(complete);
    expect(result.acknowledge_interpreters).toBe(false);
    expect(
      setInjectionPolicyRequestSchema.parse({
        ...complete,
        acknowledge_interpreters: true,
      }).acknowledge_interpreters,
    ).toBe(true);
  });

  it("refuses a non-boolean acknowledge_interpreters", () => {
    expect(
      setInjectionPolicyRequestSchema.safeParse({
        ...complete,
        acknowledge_interpreters: "yes",
      }).success,
    ).toBe(false);
  });

  it("compile-time pin: SetInjectionPolicyRequest requires every policy key and leaves the flag optional", () => {
    const full: SetInjectionPolicyRequest = {
      ...complete,
      response_mode: "filtered",
    };
    // @ts-expect-error — a partial policy is not a request body
    const partial: SetInjectionPolicyRequest = { url_allowlist: [] };
    expect(full.acknowledge_interpreters).toBeUndefined();
    expect(partial).toBeDefined();
  });

  it("still validates the policy fields", () => {
    expect(() =>
      setInjectionPolicyRequestSchema.parse({
        ...complete,
        command_allowlist: [""],
        acknowledge_interpreters: true,
      }),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// accessPolicyInputSchema
// ---------------------------------------------------------------------------

describe("accessPolicyInputSchema", () => {
  it("accepts valid policy", () => {
    const result = accessPolicyInputSchema.parse({
      principal_type: "agent",
      principal_id: "claude-code",
      permissions: ["read", "use"],
    });
    expect(result.principal_type).toBe("agent");
    expect(result.permissions).toEqual(["read", "use"]);
  });

  it("rejects empty permissions array", () => {
    expect(() =>
      accessPolicyInputSchema.parse({
        principal_type: "agent",
        principal_id: "claude-code",
        permissions: [],
      }),
    ).toThrow();
  });

  it("rejects empty principal_id", () => {
    expect(() =>
      accessPolicyInputSchema.parse({
        principal_type: "agent",
        principal_id: "",
        permissions: ["read"],
      }),
    ).toThrow();
  });

  it("rejects expires_at: 0", () => {
    expect(() =>
      accessPolicyInputSchema.parse({
        principal_type: "agent",
        principal_id: "claude-code",
        permissions: ["read"],
        expires_at: 0,
      }),
    ).toThrow();
  });

  it("rejects expires_at: -1", () => {
    expect(() =>
      accessPolicyInputSchema.parse({
        principal_type: "agent",
        principal_id: "claude-code",
        permissions: ["read"],
        expires_at: -1,
      }),
    ).toThrow();
  });

  it("takes an expires_at at the latest time a Date holds and refuses one past it, naming the bound", () => {
    const base = { principal_type: "agent", principal_id: "claude-code", permissions: ["read"] };
    expect(
      accessPolicyInputSchema.safeParse({ ...base, expires_at: 8_640_000_000_000_000 }).success,
    ).toBe(true);
    const past = accessPolicyInputSchema.safeParse({ ...base, expires_at: 8_640_000_000_000_001 });
    expect(past.success ? "" : renderSchemaIssues(past.error)).toBe(
      "expires_at: Too big: expected number to be <=8640000000000000",
    );
  });

  it("refuses an agent-type principal_id that is not a valid agent name", () => {
    const base = { permissions: ["read"] as const, principal_type: "agent" as const };
    expect(accessPolicyInputSchema.safeParse({ ...base, principal_id: "a b" }).success).toBe(false);
    expect(accessPolicyInputSchema.safeParse({ ...base, principal_id: "svc-1" }).success).toBe(
      true,
    );
    // tool/user principals stay free-string.
    expect(
      accessPolicyInputSchema.safeParse({ ...base, principal_type: "tool", principal_id: "a b" })
        .success,
    ).toBe(true);
  });
});

describe("connectionConfigSchema", () => {
  const CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

  it("accepts a git group carrying a CA PEM", () => {
    const parsed = connectionConfigSchema.safeParse({ git: { ca_pem: CA } });
    expect(parsed.success).toBe(true);
    if (parsed.success) expect(parsed.data.git).toEqual({ ca_pem: CA });
  });

  it("refuses a git group without ca_pem", () => {
    expect(connectionConfigSchema.safeParse({ git: {} }).success).toBe(false);
  });

  it("accepts an http group carrying a CA PEM alone", () => {
    const parsed = connectionConfigSchema.safeParse({ http: { ca_pem: CA } });
    expect(parsed.success).toBe(true);
    if (parsed.success) expect(parsed.data.http).toEqual({ ca_pem: CA });
  });

  it("refuses an http group without ca_pem", () => {
    expect(connectionConfigSchema.safeParse({ http: {} }).success).toBe(false);
  });

  it("refuses an empty config, naming all five groups", () => {
    const parsed = connectionConfigSchema.safeParse({});
    expect(parsed.success).toBe(false);
    if (!parsed.success) {
      expect(parsed.error.issues[0]?.message).toBe(
        "connection config must set at least one of database, ssh, mail, git or http",
      );
    }
  });

  it("still accepts each existing group alone", () => {
    expect(connectionConfigSchema.safeParse({ database: { tls_mode: "require" } }).success).toBe(
      true,
    );
    expect(
      connectionConfigSchema.safeParse({ ssh: { known_hosts: ["h ssh-ed25519 AAAA"] } }).success,
    ).toBe(true);
    expect(connectionConfigSchema.safeParse({ mail: { tls: false } }).success).toBe(true);
  });
});

describe("keptResponseHeadersSchema", () => {
  it("stores an entry in lower case", () => {
    expect(keptResponseHeadersSchema.parse(["X-RateLimit-*", "X-Request-ID"])).toEqual([
      "x-ratelimit-*",
      "x-request-id",
    ]);
  });

  it("takes 32 entries and refuses a 33rd", () => {
    const entries = Array.from({ length: 33 }, (_, i) => `x-h${i}`);
    expect(keptResponseHeadersSchema.safeParse(entries.slice(0, 32)).success).toBe(true);
    expect(keptResponseHeadersSchema.safeParse(entries).success).toBe(false);
  });

  it("takes 256 characters of a header name before an optional *, and refuses a 257th", () => {
    expect(keptResponseHeadersSchema.safeParse(["a".repeat(256)]).success).toBe(true);
    expect(keptResponseHeadersSchema.safeParse([`${"a".repeat(256)}*`]).success).toBe(true);
    expect(keptResponseHeadersSchema.safeParse(["a".repeat(257)]).success).toBe(false);
  });

  it.each(["", "x-a**", "x-*-b", "*x", "x a", "x:a", "x.a"])("refuses the entry %j", (entry) => {
    expect(keptResponseHeadersSchema.safeParse([entry]).success).toBe(false);
  });
});

describe("proxyPathPrefixSchema", () => {
  it.each([null, "", "bot", "A-z_0.9~", "a".repeat(32)])("takes %j", (prefix) => {
    expect(proxyPathPrefixSchema.parse(prefix)).toBe(prefix);
  });

  it.each(["a".repeat(33), "b/t", "b?t", "b#t", "b%t", "b t", "b:t", "b+t", undefined])(
    "refuses %j",
    (prefix) => {
      expect(proxyPathPrefixSchema.safeParse(prefix).success).toBe(false);
    },
  );
});
