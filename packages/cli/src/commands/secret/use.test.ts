import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Command } from "commander";
import { ErrorCode, VaultError } from "@harpoc/shared";

const { mockEngine } = vi.hoisted(() => ({
  mockEngine: {
    useSecret: vi.fn(),
    verifyToken: vi.fn(),
    auditScopeRefusal: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { registerSecretUseCommand, summarizeResult } from "./use.js";
import { buildCli, spyCli, tokenFixture, type CliSpies } from "../../__fixtures__/cli-harness.js";
import { expectAbsent } from "@harpoc/test-utils";

const HTTP_ARGS = ["--action", "http", "--url", "https://api.example.com/v1"];

const run = buildCli(
  (program) => registerSecretUseCommand(program.command("secret")),
  ["secret", "use"],
);

describe("secret use — token-scoped path", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200, body: "ok" });
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["use"] }));
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("passes no caller when no token is supplied — the trusted local path is unchanged", async () => {
    await run(["secret://api-key", ...HTTP_ARGS]);
    expect(mockEngine.verifyToken).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledWith(
      "secret://api-key",
      expect.objectContaining({ type: "http" }),
      undefined,
    );
  });

  it("verifies the token and attributes the call to the cli interface", async () => {
    await run(["secret://api-key", ...HTTP_ARGS, "--token", "jwt-value"]);
    expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
    expect(mockEngine.useSecret).toHaveBeenCalledWith(
      "secret://api-key",
      expect.objectContaining({ type: "http" }),
      {
        principal_type: "agent",
        principal_id: "agent-1",
        token_id: "jti-1",
        token_expires_at: 2_000_000_000_000,
        interface: "cli",
      },
    );
  });

  it("carries the token's principal type and project into the caller", async () => {
    mockEngine.verifyToken.mockReturnValue(
      tokenFixture({ scope: ["use"], sub: "tool-7", principal_type: "tool", project: "api" }),
    );
    await run(["secret://api/api-key", ...HTTP_ARGS, "--token", "jwt-value"]);
    expect(mockEngine.useSecret).toHaveBeenCalledWith("secret://api/api-key", expect.anything(), {
      principal_type: "tool",
      principal_id: "tool-7",
      token_id: "jti-1",
      token_expires_at: 2_000_000_000_000,
      project: "api",
      interface: "cli",
    });
  });

  it("reads an ambient HARPOC_TOKEN when no flag is given", async () => {
    process.env.HARPOC_TOKEN = "env-jwt";
    await run(["secret://api-key", ...HTTP_ARGS]);
    expect(mockEngine.verifyToken).toHaveBeenCalledWith("env-jwt");
  });

  it("an explicit --token wins over an ambient HARPOC_TOKEN", async () => {
    process.env.HARPOC_TOKEN = "env-jwt";
    await run(["secret://api-key", ...HTTP_ARGS, "--token", "flag-jwt"]);
    expect(mockEngine.verifyToken).toHaveBeenCalledWith("flag-jwt");
    expect(mockEngine.verifyToken).toHaveBeenCalledTimes(1);
  });

  // A present-but-empty token must not degrade into the MORE privileged path.
  it("refuses an empty --token instead of silently using the trusted local path", async () => {
    await expect(run(["secret://api-key", ...HTTP_ARGS, "--token", ""])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("supplied but empty"));
    expect(mockEngine.verifyToken).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("refuses an empty ambient HARPOC_TOKEN the same way", async () => {
    process.env.HARPOC_TOKEN = "";
    await expect(run(["secret://api-key", ...HTTP_ARGS])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("HARPOC_TOKEN"));
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("an absent HARPOC_TOKEN is still the trusted local path (the control)", async () => {
    delete process.env.HARPOC_TOKEN;
    await run(["secret://api-key", ...HTTP_ARGS]);
    expect(mockEngine.useSecret).toHaveBeenCalledWith(
      "secret://api-key",
      expect.anything(),
      undefined,
    );
  });

  it("documents the argv exposure its sibling token flags document", () => {
    const program = new Command();
    const secret = program.command("secret");
    registerSecretUseCommand(secret);
    const use = secret.commands.find((c) => c.name() === "use");
    const tokenOption = use?.options.find((o) => o.long === "--token");
    expect(tokenOption?.description).toMatch(/HARPOC_TOKEN/);
    expect(tokenOption?.description).toMatch(/visible to other local processes/i);
  });
});

describe("secret use — token denials refuse before the injection runs", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  async function expectDenied(args: string[], code: ErrorCode): Promise<void> {
    await expect(run(args)).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining(code));
    // The load-bearing half: the credential was never injected.
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalled();
  }

  it("refuses a token without the use permission", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));
    await expectDenied(
      ["secret://api-key", ...HTTP_ARGS, "--token", "jwt", "--json"],
      ErrorCode.ACCESS_DENIED,
    );
    expect(mockEngine.auditScopeRefusal.mock.calls).toEqual([
      [
        {
          principal_type: "agent",
          principal_id: "agent-1",
          token_id: "jti-1",
          token_expires_at: 2_000_000_000_000,
          interface: "cli",
        },
        "secret use",
        "permission",
      ],
    ]);
  });

  it("refuses a project-scoped token on another project's secret", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["use"], project: "api" }));
    await expectDenied(
      ["secret://web/api-key", ...HTTP_ARGS, "--token", "jwt", "--json"],
      ErrorCode.ACCESS_DENIED,
    );
    expect(mockEngine.auditScopeRefusal.mock.calls).toEqual([
      [
        {
          principal_type: "agent",
          principal_id: "agent-1",
          token_id: "jti-1",
          token_expires_at: 2_000_000_000_000,
          project: "api",
          interface: "cli",
        },
        "secret use",
        "project",
      ],
    ]);
  });

  it("refuses a name-pattern-scoped token on a non-matching secret", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["use"], secrets: ["db-*"] }));
    await expectDenied(
      ["secret://api-key", ...HTTP_ARGS, "--token", "jwt", "--json"],
      ErrorCode.ACCESS_DENIED,
    );
    expect(mockEngine.auditScopeRefusal.mock.calls).toEqual([
      [
        {
          principal_type: "agent",
          principal_id: "agent-1",
          token_id: "jti-1",
          token_expires_at: 2_000_000_000_000,
          secrets: ["db-*"],
          interface: "cli",
        },
        "secret use",
        "secret",
      ],
    ]);
  });

  it("refuses an expired token (verification, not scope)", async () => {
    mockEngine.verifyToken.mockImplementation(() => {
      throw VaultError.tokenExpired();
    });
    await expectDenied(
      ["secret://api-key", ...HTTP_ARGS, "--token", "jwt", "--json"],
      ErrorCode.TOKEN_EXPIRED,
    );
  });

  it("refuses a revoked token", async () => {
    mockEngine.verifyToken.mockImplementation(() => {
      throw VaultError.tokenRevoked();
    });
    await expectDenied(
      ["secret://api-key", ...HTTP_ARGS, "--token", "jwt", "--json"],
      ErrorCode.TOKEN_REVOKED,
    );
  });

  it("allows the matching name pattern — the denials above are the scope, not a blanket refusal", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["use"], secrets: ["db-*"] }));
    await run(["secret://db-main", ...HTTP_ARGS, "--token", "jwt"]);
    expect(mockEngine.useSecret).toHaveBeenCalledWith(
      "secret://db-main",
      expect.anything(),
      expect.objectContaining({ interface: "cli" }),
    );
  });
});

// The command's flag→action mapping had no test file at all: `buildAction`
// mapped every one of the six contexts untested, and the only invocation of
// `secret use` anywhere in the repo was a platform-gated negative control.
describe("secret use — buildAction covers all six contexts", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  it("http: method, url, injection, extra headers and body", async () => {
    await run([
      "secret://k",
      "--action",
      "http",
      "--method",
      "POST",
      "--url",
      "https://api.example.com/v1",
      "--injection",
      "header",
      "--header-name",
      "X-Api-Key",
      "--body",
      "payload",
      "--header",
      "X-Trace: abc",
    ]);
    expect(actionOf()).toMatchObject({
      type: "http",
      method: "POST",
      url: "https://api.example.com/v1",
      body: "payload",
      headers: { "X-Trace": "abc" },
      injection: { type: "header", header_name: "X-Api-Key" },
    });
  });

  it("process: command, repeated args, env var and cwd", async () => {
    await run([
      "secret://k",
      "--action",
      "process",
      "--command",
      "/usr/bin/printenv",
      "--arg",
      "TOKEN",
      "--arg",
      "HOME",
      "--env-var",
      "TOKEN",
      "--cwd",
      "/tmp",
    ]);
    expect(actionOf()).toMatchObject({
      type: "process",
      command: "/usr/bin/printenv",
      args: ["TOKEN", "HOME"],
      env_var: "TOKEN",
      working_directory: "/tmp",
    });
  });

  it("process: --env-var __proto__ is refused by the schema, exit 1, and the engine is never reached", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "process",
        "--command",
        "/usr/bin/printenv",
        "--env-var",
        "__proto__",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toBe(
      "Error: [SCHEMA_VALIDATION_ERROR] env_var: Invalid environment variable name",
    );
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("mcp: server, tool and JSON-parsed arguments", async () => {
    await run([
      "secret://k",
      "--action",
      "mcp",
      "--server",
      "downstream",
      "--tool",
      "reveal",
      "--arguments",
      '{"n":1}',
    ]);
    expect(actionOf()).toMatchObject({
      type: "mcp",
      server: "downstream",
      tool: "reveal",
      arguments: { n: 1 },
    });
  });

  it("mcp: malformed --arguments names the flag instead of failing in the schema", async () => {
    await expect(
      run(["secret://k", "--action", "mcp", "--server", "s", "--tool", "t", "--arguments", "{"]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--arguments"));
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("database: engine, host, numeric port, database, query and repeated params", async () => {
    await run([
      "secret://k",
      "--action",
      "database",
      "--engine",
      "postgresql",
      "--host",
      "db.internal",
      "--port",
      "5432",
      "--database",
      "app",
      "--query",
      "SELECT $1::int",
      "--param",
      "42",
    ]);
    expect(actionOf()).toMatchObject({
      type: "database",
      engine: "postgresql",
      host: "db.internal",
      port: 5432,
      database: "app",
      query: "SELECT $1::int",
      params: ["42"],
    });
  });

  it("git: operation, repository, args and cwd", async () => {
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "clone",
      "--repository",
      "https://git.example.com/x.git",
      "--arg",
      "--depth=1",
      "--cwd",
      "/tmp/work",
    ]);
    expect(actionOf()).toMatchObject({
      type: "git",
      operation: "clone",
      repository: "https://git.example.com/x.git",
      args: ["--depth=1"],
      working_directory: "/tmp/work",
    });
  });

  it("ssh: host, user and command", async () => {
    await run([
      "secret://k",
      "--action",
      "ssh",
      "--host",
      "10.0.0.5",
      "--user",
      "deploy",
      "--command",
      "id -un",
    ]);
    expect(actionOf()).toMatchObject({
      type: "ssh",
      host: "10.0.0.5",
      user: "deploy",
      command: "id -un",
    });
  });

  it("ssh: --port reaches the action", async () => {
    await run([
      "secret://k",
      "--action",
      "ssh",
      "--host",
      "10.0.0.5",
      "--user",
      "deploy",
      "--command",
      "id -un",
      "--port",
      "2222",
    ]);
    expect(actionOf()).toMatchObject({ type: "ssh", port: 2222 });
  });

  it("--timeout-ms reaches every context that accepts it", async () => {
    const contexts: [string, string[]][] = [
      ["http", ["--url", "https://api.example.com/v1"]],
      ["process", ["--command", "/usr/bin/printenv", "--env-var", "TOKEN"]],
      ["mcp", ["--server", "s", "--tool", "t"]],
      [
        "database",
        ["--engine", "postgresql", "--host", "db.internal", "--database", "a", "--query", "SELECT"],
      ],
      ["git", ["--operation", "clone", "--repository", "https://git.example.com/x.git"]],
      ["ssh", ["--host", "10.0.0.5", "--user", "u", "--command", "id"]],
    ];
    for (const [action, args] of contexts) {
      vi.clearAllMocks();
      mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
      await run(["secret://k", "--action", action, ...args, "--timeout-ms", "5000"]);
      expect(actionOf()).toMatchObject({ type: action, timeout_ms: 5000 });
    }
  });

  it("a non-integer --timeout-ms names the flag", async () => {
    await expect(run(["secret://k", ...HTTP_ARGS, "--timeout-ms", "soon"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--timeout-ms"));
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });
});

// v1.3: the five Extended Injection Contexts (smtp, imap, websocket, sftp,
// docker_registry) buildAction gained, plus --action-file. Mirrors the
// six-context describe block above: one happy case (flags in → exact
// action object out) and one schema refusal per context.
describe("secret use — buildAction covers the five v1.3 contexts", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  it("smtp: host, from, repeated to, subject, text and security", async () => {
    await run([
      "secret://k",
      "--action",
      "smtp",
      "--host",
      "smtp.example.com",
      "--from",
      "alerts@example.com",
      "--to",
      "a@example.com",
      "--to",
      "b@example.com",
      "--subject",
      "Report",
      "--text",
      "body text",
      "--security",
      "starttls",
    ]);
    expect(actionOf()).toMatchObject({
      type: "smtp",
      host: "smtp.example.com",
      from: "alerts@example.com",
      to: ["a@example.com", "b@example.com"],
      subject: "Report",
      text: "body text",
      security: "starttls",
    });
  });

  it("smtp: a missing --to (min 1 recipient) is refused by the schema", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "smtp",
        "--host",
        "smtp.example.com",
        "--from",
        "alerts@example.com",
        "--subject",
        "Report",
        "--text",
        "body text",
      ]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    // The refusal must come from the schema (recipient count), not from
    // --action itself being unrecognized — pins the real failure reason.
    expect(spies.errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("--action must be one of"),
    );
  });

  it("imap: host, mailbox, and a fetch operation with repeated uids and parts", async () => {
    await run([
      "secret://k",
      "--action",
      "imap",
      "--host",
      "imap.example.com",
      "--mailbox",
      "Archive",
      "--operation",
      "fetch",
      "--uid",
      "1",
      "--uid",
      "2",
      "--parts",
      "headers",
    ]);
    expect(actionOf()).toMatchObject({
      type: "imap",
      host: "imap.example.com",
      mailbox: "Archive",
      operation: { kind: "fetch", uids: [1, 2], parts: "headers" },
    });
  });

  it("imap: --uid refuses a non-decimal integer literal", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "imap",
        "--host",
        "imap.example.com",
        "--mailbox",
        "Archive",
        "--operation",
        "fetch",
        "--uid",
        "0x10",
        "--parts",
        "headers",
      ]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--uid must be an integer"),
    );
  });

  it("imap: --account maps the XOAUTH2 identity into the action", async () => {
    await run([
      "secret://k",
      "--action",
      "imap",
      "--host",
      "imap.example.com",
      "--account",
      "agent@example.com",
      "--operation",
      "search",
      "--search-unseen",
    ]);
    expect(actionOf()).toMatchObject({
      type: "imap",
      host: "imap.example.com",
      account: "agent@example.com",
      operation: { kind: "search", unseen: true },
    });
  });

  it("imap: a store operation with no --uid (min 1) is refused by the schema", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "imap",
        "--host",
        "imap.example.com",
        "--operation",
        "store",
        "--add-flag",
        "\\Seen",
      ]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("--action must be one of"),
    );
  });

  it("websocket: url, injection, message, collect window and subprotocols", async () => {
    await run([
      "secret://k",
      "--action",
      "websocket",
      "--url",
      "wss://ws.example.com/socket",
      "--injection",
      "header",
      "--header-name",
      "X-Api-Key",
      "--message",
      "hello",
      "--collect-max",
      "3",
      "--collect-window",
      "1000",
      "--subprotocol",
      "chat",
    ]);
    expect(actionOf()).toMatchObject({
      type: "websocket",
      url: "wss://ws.example.com/socket",
      injection: { type: "header", header_name: "X-Api-Key" },
      message: "hello",
      collect: { max_messages: 3, window_ms: 1000 },
      subprotocols: ["chat"],
    });
  });

  it("websocket: a plain ws:// URL to a non-loopback host is refused by the schema", async () => {
    await expect(
      run(["secret://k", "--action", "websocket", "--url", "ws://ws.example.com/socket"]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("--action must be one of"),
    );
  });

  it("sftp: host, user, operation, remote and local paths", async () => {
    await run([
      "secret://k",
      "--action",
      "sftp",
      "--host",
      "sftp.example.com",
      "--user",
      "deploy",
      "--operation",
      "upload",
      "--remote",
      "/var/data/file.txt",
      "--local",
      "/tmp/file.txt",
    ]);
    expect(actionOf()).toMatchObject({
      type: "sftp",
      host: "sftp.example.com",
      user: "deploy",
      operation: "upload",
      remote_path: "/var/data/file.txt",
      local_path: "/tmp/file.txt",
    });
  });

  it("sftp: --port reaches the action", async () => {
    await run([
      "secret://k",
      "--action",
      "sftp",
      "--host",
      "sftp.example.com",
      "--user",
      "deploy",
      "--operation",
      "list",
      "--remote",
      "/var/data",
      "--port",
      "2222",
    ]);
    expect(actionOf()).toMatchObject({ type: "sftp", port: 2222 });
  });

  it("--port refuses a non-decimal integer literal", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "database",
        "--engine",
        "postgresql",
        "--host",
        "db.internal",
        "--database",
        "app",
        "--query",
        "SELECT 1",
        "--port",
        "0x10",
      ]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--port must be an integer"),
    );
  });

  it("sftp: --local paired with a list operation is refused by the schema", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "sftp",
        "--host",
        "sftp.example.com",
        "--user",
        "deploy",
        "--operation",
        "list",
        "--remote",
        "/var/data",
        "--local",
        "/tmp/x",
      ]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("--action must be one of"),
    );
  });

  it("docker_registry: operation and image", async () => {
    await run([
      "secret://k",
      "--action",
      "docker_registry",
      "--operation",
      "pull",
      "--image",
      "registry.example.com/team/app:latest",
    ]);
    expect(actionOf()).toMatchObject({
      type: "docker_registry",
      operation: "pull",
      image: "registry.example.com/team/app:latest",
    });
  });

  it("docker_registry: an invalid image reference is refused by the schema", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "docker_registry",
        "--operation",
        "pull",
        "--image",
        "not a valid ref",
      ]),
    ).rejects.toThrow("process.exit");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    expect(spies.errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("--action must be one of"),
    );
  });
});

// The documented `secret use` flags
// on the interface the documentation names — each flag parsed by the command
// and asserted as the exact action the engine mock receives.
describe("secret use — the query and basic_auth injection modes", () => {
  const TARGET_URL = "https://127.0.0.1/v1";
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  it("--injection query --query-param builds the query injection, nothing else changed", async () => {
    await run([
      "secret://k",
      "--url",
      TARGET_URL,
      "--injection",
      "query",
      "--query-param",
      "api_key",
    ]);
    expect(actionOf()).toEqual({
      type: "http",
      method: "GET",
      url: TARGET_URL,
      injection: { type: "query", query_param: "api_key" },
    });
  });

  it("--injection basic_auth builds the basic_auth injection, nothing else changed", async () => {
    await run(["secret://k", "--url", TARGET_URL, "--injection", "basic_auth"]);
    expect(actionOf()).toEqual({
      type: "http",
      method: "GET",
      url: TARGET_URL,
      injection: { type: "basic_auth" },
    });
  });
});

describe("secret use — --response-mode", () => {
  const TARGET_URL = "https://127.0.0.1/v1";
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  // Serves the documented-flag mapping's --response-mode row too.
  it("--response-mode status_only builds the action's response_mode", async () => {
    await run(["secret://k", "--url", TARGET_URL, "--response-mode", "status_only"]);
    expect(actionOf()).toEqual({
      type: "http",
      method: "GET",
      url: TARGET_URL,
      injection: { type: "bearer" },
      response_mode: "status_only",
    });
  });

  // getting-started.md: an override looser than the policy is "rejected with
  // RESPONSE_MODE_NOT_ALLOWED before the request executes". The request is the
  // engine's to make: the mock's refusing useSecret is the one engine call and
  // nothing reaches stdout.
  it("a loosened override refused RESPONSE_MODE_NOT_ALLOWED exits 1 with the error and no result", async () => {
    mockEngine.useSecret.mockRejectedValueOnce(
      VaultError.responseModeNotAllowed("full", "filtered"),
    );
    await expect(
      run(["secret://k", "--url", TARGET_URL, "--response-mode", "full"]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toBe(
      'Error: [RESPONSE_MODE_NOT_ALLOWED] Response mode "full" not allowed: secret policy is "filtered" and overrides may only tighten',
    );
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(1);
    expect(actionOf()).toMatchObject({ type: "http", response_mode: "full" });
    expect(spies.stdout()).toBe("");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

describe("secret use — buildAction maps each documented flag", () => {
  const TARGET_URL = "https://127.0.0.1/v1";
  const SMTP_ARGS = [
    "--action",
    "smtp",
    "--host",
    "127.0.0.1",
    "--from",
    "alerts@example.com",
    "--to",
    "a@example.com",
    "--subject",
    "Report",
    "--text",
    "body text",
  ];
  const SMTP_ACTION = {
    type: "smtp",
    host: "127.0.0.1",
    security: "tls",
    from: "alerts@example.com",
    to: ["a@example.com"],
    subject: "Report",
    text: "body text",
  };
  const IMAP_ARGS = ["--action", "imap", "--host", "127.0.0.1"];
  const IMAP_ACTION = { type: "imap", host: "127.0.0.1", mailbox: "INBOX" };
  const BOOTSTRAP_KEY =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=";
  const BOOTSTRAP_ARGS = [
    "--action",
    "ssh",
    "--operation",
    "bootstrap",
    "--host",
    "h1.example",
    "--user",
    "ubuntu",
  ];
  const BOOT = {
    type: "ssh",
    operation: "bootstrap",
    host: "h1.example",
    user: "ubuntu",
    public_key: BOOTSTRAP_KEY,
  };
  const RENDER_ARGS = ["--action", "sftp", "--operation", "render", "--entry", "env"];
  const RENDER = { type: "sftp", operation: "render", entry: "env" };
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  it("http: --follow-redirects reaches follow_redirects", async () => {
    await run(["secret://k", "--url", TARGET_URL, "--follow-redirects", "none"]);
    expect(actionOf()).toEqual({
      type: "http",
      method: "GET",
      url: TARGET_URL,
      injection: { type: "bearer" },
      follow_redirects: "none",
    });
  });

  it("smtp: repeated --cc reaches cc", async () => {
    await run(["secret://k", ...SMTP_ARGS, "--cc", "c1@example.com", "--cc", "c2@example.com"]);
    expect(actionOf()).toEqual({ ...SMTP_ACTION, cc: ["c1@example.com", "c2@example.com"] });
  });

  it("smtp: repeated --bcc reaches bcc", async () => {
    await run(["secret://k", ...SMTP_ARGS, "--bcc", "b1@example.com", "--bcc", "b2@example.com"]);
    expect(actionOf()).toEqual({ ...SMTP_ACTION, bcc: ["b1@example.com", "b2@example.com"] });
  });

  it("smtp: --html reaches html", async () => {
    await run(["secret://k", ...SMTP_ARGS, "--html", "<p>body</p>"]);
    expect(actionOf()).toEqual({ ...SMTP_ACTION, html: "<p>body</p>" });
  });

  it("smtp: repeated --attachment reaches attachments as paths, unread by the CLI", async () => {
    await run([
      "secret://k",
      ...SMTP_ARGS,
      "--attachment",
      "/tmp/a.pdf",
      "--attachment",
      "/tmp/b.txt",
    ]);
    expect(actionOf()).toEqual({
      ...SMTP_ACTION,
      attachments: [{ path: "/tmp/a.pdf" }, { path: "/tmp/b.txt" }],
    });
  });

  it("smtp: --port reaches port", async () => {
    await run(["secret://k", ...SMTP_ARGS, "--port", "2525"]);
    expect(actionOf()).toEqual({ ...SMTP_ACTION, port: 2525 });
  });

  it("imap: --search-since reaches the search operation's since", async () => {
    await run([
      "secret://k",
      ...IMAP_ARGS,
      "--operation",
      "search",
      "--search-since",
      "2026-01-02",
    ]);
    expect(actionOf()).toEqual({
      ...IMAP_ACTION,
      operation: { kind: "search", since: "2026-01-02" },
    });
  });

  it("imap: --search-from reaches the search operation's from", async () => {
    await run([
      "secret://k",
      ...IMAP_ARGS,
      "--operation",
      "search",
      "--search-from",
      "boss@example.com",
    ]);
    expect(actionOf()).toEqual({
      ...IMAP_ACTION,
      operation: { kind: "search", from: "boss@example.com" },
    });
  });

  it("imap: --search-subject reaches the search operation's subject", async () => {
    await run(["secret://k", ...IMAP_ARGS, "--operation", "search", "--search-subject", "Invoice"]);
    expect(actionOf()).toEqual({
      ...IMAP_ACTION,
      operation: { kind: "search", subject: "Invoice" },
    });
  });

  it("imap: --search-text reaches the search operation's text", async () => {
    await run(["secret://k", ...IMAP_ARGS, "--operation", "search", "--search-text", "overdue"]);
    expect(actionOf()).toEqual({
      ...IMAP_ACTION,
      operation: { kind: "search", text: "overdue" },
    });
  });

  it("imap: repeated --remove-flag reaches the store operation's remove_flags", async () => {
    await run([
      "secret://k",
      ...IMAP_ARGS,
      "--operation",
      "store",
      "--uid",
      "7",
      "--remove-flag",
      "\\Seen",
      "--remove-flag",
      "\\Flagged",
    ]);
    expect(actionOf()).toEqual({
      ...IMAP_ACTION,
      operation: { kind: "store", uids: [7], remove_flags: ["\\Seen", "\\Flagged"] },
    });
  });

  it("imap: --target-mailbox reaches the move operation's target_mailbox", async () => {
    await run([
      "secret://k",
      ...IMAP_ARGS,
      "--operation",
      "move",
      "--uid",
      "7",
      "--target-mailbox",
      "Archive",
    ]);
    expect(actionOf()).toEqual({
      ...IMAP_ACTION,
      operation: { kind: "move", uids: [7], target_mailbox: "Archive" },
    });
  });

  it("imap: --port reaches port in place of the 993 default", async () => {
    await run(["secret://k", ...IMAP_ARGS, "--operation", "expunge", "--port", "1993"]);
    expect(actionOf()).toEqual({ ...IMAP_ACTION, port: 1993, operation: { kind: "expunge" } });
  });

  it("imap: --host with an embedded port and no --port hands on no port", async () => {
    await run([
      "secret://k",
      "--action",
      "imap",
      "--host",
      "127.0.0.1:1993",
      "--operation",
      "expunge",
    ]);
    expect(actionOf()).toEqual({
      type: "imap",
      host: "127.0.0.1:1993",
      mailbox: "INBOX",
      operation: { kind: "expunge" },
    });
  });

  it("--operation bootstrap with --public-key and --sudoers builds the bootstrap action", async () => {
    await run(["secret://k", ...BOOTSTRAP_ARGS, "--public-key", BOOTSTRAP_KEY, "--sudoers"]);
    expect(actionOf()).toEqual({ ...BOOT, sudoers: true });
  });

  it("--command beside --operation bootstrap is refused naming command, nothing run", async () => {
    await expect(
      run(["secret://k", ...BOOTSTRAP_ARGS, "--public-key", BOOTSTRAP_KEY, "--command", "id"]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toBe(
      'Error: [SCHEMA_VALIDATION_ERROR] <root>: Unrecognized key: "command"',
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("--operation clone with --action ssh is refused", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "ssh",
        "--host",
        "h1.example",
        "--user",
        "ubuntu",
        "--command",
        "id",
        "--operation",
        "clone",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toBe(
      "Error: [SCHEMA_VALIDATION_ERROR] operation: must be one of bootstrap",
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--operation render with --entry builds the render action", async () => {
    await run(["secret://k", ...RENDER_ARGS]);
    expect(actionOf()).toEqual(RENDER);
  });

  it("--timeout-ms reaches a render", async () => {
    await run(["secret://k", ...RENDER_ARGS, "--timeout-ms", "300000"]);
    expect(actionOf()).toEqual({ ...RENDER, timeout_ms: 300_000 });
  });

  it("--host beside --operation render is refused naming host, nothing run", async () => {
    await expect(run(["secret://k", ...RENDER_ARGS, "--host", "h1.example"])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toBe(
      'Error: [SCHEMA_VALIDATION_ERROR] <root>: Unrecognized key: "host"',
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("--entry beside --operation upload is refused naming entry", async () => {
    await expect(
      run([
        "secret://k",
        "--action",
        "sftp",
        "--operation",
        "upload",
        "--host",
        "h1.example",
        "--user",
        "deploy",
        "--remote",
        "/srv/app/report.txt",
        "--local",
        "/var/tmp/report.txt",
        "--entry",
        "env",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toBe(
      'Error: [SCHEMA_VALIDATION_ERROR] <root>: Unrecognized key: "entry"',
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });
});

// M6: the git operations fetch and ls-remote and the repeatable --refspec,
// each asserted as the whole action the engine mock receives.
describe("secret use — git fetch and ls-remote", () => {
  const REPOSITORY = "https://127.0.0.1/team/repo.git";
  const LISTING =
    "89e6c64ea37d3a40c03b05d08ea2c8c39c68944d\tHEAD\n" +
    "89e6c64ea37d3a40c03b05d08ea2c8c39c68944d\trefs/heads/main\n";
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({
      type: "git",
      operation: "fetch",
      exit_code: 0,
      stdout: "",
      stderr: "",
    });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  it("--operation's help names fetch and ls-remote for git; --refspec is git fetch's, repeatable", () => {
    const program = new Command();
    const secret = program.command("secret");
    registerSecretUseCommand(secret);
    const use = secret.commands.find((c) => c.name() === "use");
    const description = (flag: string): string | undefined =>
      use?.options.find((o) => o.long === flag)?.description;
    expect(description("--operation")).toBe(
      "Operation: clone|pull|push|fetch|ls-remote (git); bootstrap (ssh); search|fetch|store|move|copy|expunge (imap); upload|download|list|render (sftp); pull|push (docker_registry)",
    );
    expect(description("--refspec")).toBe(
      "Refspec selecting what to fetch from the repository (repeatable, git fetch)",
    );
  });

  it("--entry's help names the render entry of the secret's injection policy (sftp render)", () => {
    const program = new Command();
    const secret = program.command("secret");
    registerSecretUseCommand(secret);
    const use = secret.commands.find((c) => c.name() === "use");
    expect(use?.options.find((o) => o.long === "--entry")?.description).toBe(
      "Render entry of the secret's injection policy (sftp render)",
    );
  });

  it("--cwd's help names the git action beside the process action, and the clone a daemon serves", () => {
    const program = new Command();
    const secret = program.command("secret");
    registerSecretUseCommand(secret);
    const use = secret.commands.find((c) => c.name() === "use");
    expect(use?.options.find((o) => o.long === "--cwd")?.description).toBe(
      "Working directory (process action); working tree or clone destination (git action; a clone a daemon serves requires it)",
    );
  });

  it("the description names the first login and the file written from other secrets' values", () => {
    const program = new Command();
    const secret = program.command("secret");
    registerSecretUseCommand(secret);
    const use = secret.commands.find((c) => c.name() === "use");
    expect(use?.description()).toContain("the first login to a host by its stored password");
    expect(use?.description()).toContain("a file written from other secrets' values");
  });

  it("fetch: repeated --refspec reaches refspecs in order, git options ride --arg", async () => {
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "fetch",
      "--repository",
      REPOSITORY,
      "--refspec",
      "+refs/heads/*",
      "--refspec",
      "^refs/heads/wip",
      "--refspec",
      "refs/tags/v1",
      "--arg",
      "--prune",
      "--arg",
      "--depth=1",
      "--arg",
      "--tags",
      "--cwd",
      "/tmp/work",
    ]);
    expect(actionOf()).toEqual({
      type: "git",
      operation: "fetch",
      repository: REPOSITORY,
      refspecs: ["+refs/heads/*", "^refs/heads/wip", "refs/tags/v1"],
      args: ["--prune", "--depth=1", "--tags"],
      working_directory: "/tmp/work",
    });
  });

  it("fetch: without --refspec the action carries no refspecs", async () => {
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "fetch",
      "--repository",
      REPOSITORY,
      "--cwd",
      "/tmp/work",
    ]);
    expect(actionOf()).toEqual({
      type: "git",
      operation: "fetch",
      repository: REPOSITORY,
      args: [],
      working_directory: "/tmp/work",
    });
    expect(actionOf().refspecs).toBeUndefined();
  });

  it("ls-remote: operation and repository, no refspecs and no working directory", async () => {
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "ls-remote",
      "--repository",
      REPOSITORY,
    ]);
    expect(actionOf()).toEqual({
      type: "git",
      operation: "ls-remote",
      repository: REPOSITORY,
      args: [],
    });
  });

  it("--refspec on another git operation reaches the engine whole: the CLI neither refuses nor drops it", async () => {
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "pull",
      "--repository",
      REPOSITORY,
      "--refspec",
      "refs/heads/main",
      "--cwd",
      "/tmp/work",
    ]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(1);
    expect(actionOf()).toEqual({
      type: "git",
      operation: "pull",
      repository: REPOSITORY,
      refspecs: ["refs/heads/main"],
      args: [],
      working_directory: "/tmp/work",
    });
  });

  it("--refspec on a non-git action is not mapped, as --repository is not", async () => {
    await run(["secret://k", "--url", REPOSITORY, "--refspec", "refs/heads/main"]);
    expect(actionOf()).toEqual({
      type: "http",
      method: "GET",
      url: REPOSITORY,
      injection: { type: "bearer" },
    });
  });

  it("--action-file conflicts with --refspec, naming it in the INVALID_INPUT refusal", async () => {
    await expect(
      run([
        "secret://k",
        "--action-file",
        "/nonexistent/action.json",
        "--refspec",
        "refs/heads/main",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.stderr()).toBe(
      "Error: [INVALID_INPUT] --action-file conflicts with --refspec — supply the action via the file or the flags, not both.",
    );
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("ls-remote: --json prints the listing exactly, tabs, line feeds and the trailing newline kept", async () => {
    mockEngine.useSecret.mockResolvedValueOnce({
      type: "git",
      operation: "ls-remote",
      exit_code: 0,
      stdout: LISTING,
      stderr: "",
    });
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "ls-remote",
      "--repository",
      REPOSITORY,
      "--json",
    ]);
    expect(JSON.parse(spies.stdout())).toStrictEqual({
      type: "git",
      operation: "ls-remote",
      exit_code: 0,
      stdout: LISTING,
      stderr: "",
    });
  });

  it("ls-remote: a non-zero exit_code (--exit-code, no match) is printed and the command exits 0", async () => {
    mockEngine.useSecret.mockResolvedValueOnce({
      type: "git",
      operation: "ls-remote",
      exit_code: 2,
      stdout: "",
      stderr: "",
    });
    await run([
      "secret://k",
      "--action",
      "git",
      "--operation",
      "ls-remote",
      "--repository",
      REPOSITORY,
      "--arg",
      "--exit-code",
    ]);
    expect(actionOf()).toEqual({
      type: "git",
      operation: "ls-remote",
      repository: REPOSITORY,
      args: ["--exit-code"],
    });
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(spies.stdout()).toBe("type       git\noperation  ls-remote\nexit_code  2");
  });
});

describe("secret use — --action-file", () => {
  let spies: CliSpies;
  let tempDir: string;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "imap", operation: "expunge", affected: 0 });
    tempDir = join(
      tmpdir(),
      `harpoc-use-action-file-${String(Date.now())}-${Math.random().toString(36).slice(2)}`,
    );
    mkdirSync(tempDir, { recursive: true });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  function actionOf(): Record<string, unknown> {
    const call = mockEngine.useSecret.mock.calls[0] as unknown[] | undefined;
    if (!call) throw new Error("useSecret was never called");
    return call[1] as Record<string, unknown>;
  }

  it("round-trips a complete action document through the same schema buildAction feeds", async () => {
    const filePath = join(tempDir, "action.json");
    const action = {
      type: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: { kind: "expunge" },
    };
    writeFileSync(filePath, JSON.stringify(action));
    await run(["secret://k", "--action-file", filePath]);
    expect(actionOf()).toEqual(action);
  });

  // The CLI has no flag for a redis or mongodb `command` — --action-file
  // is the one way the CLI reaches those engines.
  it.each([
    {
      type: "database",
      engine: "redis",
      host: "127.0.0.1",
      port: 6379,
      database: "0",
      command: ["GET", "session:42"],
    },
    {
      type: "database",
      engine: "mongodb",
      host: "127.0.0.1",
      port: 27017,
      database: "app",
      command: { find: "users", filter: { active: true }, limit: 1 },
    },
  ])("a $engine database action with its command reaches the engine verbatim", async (action) => {
    const filePath = join(tempDir, "action.json");
    writeFileSync(filePath, JSON.stringify(action));
    await run(["secret://k", "--action-file", filePath]);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(1);
    expect(mockEngine.useSecret).toHaveBeenCalledWith("secret://k", action, undefined);
  });

  it("conflicts with an action-shaping flag, naming both in an INVALID_INPUT refusal", async () => {
    const filePath = join(tempDir, "action.json");
    writeFileSync(
      filePath,
      JSON.stringify({
        type: "imap",
        host: "imap.example.com",
        mailbox: "INBOX",
        operation: { kind: "expunge" },
      }),
    );
    await expect(
      run(["secret://k", "--action-file", filePath, "--url", "https://api.example.com"]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("INVALID_INPUT"));
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--action-file"));
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--url"));
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("a nonexistent --action-file path is refused as INVALID_INPUT, not a crash", async () => {
    await expect(
      run(["secret://k", "--action-file", join(tempDir, "missing.json")]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("INVALID_INPUT"));
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("a missing --action-file names the path and the errno code, never node's sentence", async () => {
    const missing = join(tempDir, "missing.json");
    await expect(run(["secret://k", "--action-file", missing])).rejects.toThrow("process.exit");
    expectAbsent(spies.stderr(), "no such file or directory", "stderr");
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [INVALID_INPUT] --action-file could not be read: ${missing} (ENOENT)`],
    ]);
  });

  it("malformed JSON in --action-file is refused as INVALID_INPUT", async () => {
    const filePath = join(tempDir, "bad.json");
    writeFileSync(filePath, "{not json");
    await expect(run(["secret://k", "--action-file", filePath])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("INVALID_INPUT"));
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });

  it("--action-file alone (no other flags) is not a false-positive conflict", async () => {
    const filePath = join(tempDir, "action.json");
    writeFileSync(
      filePath,
      JSON.stringify({
        type: "docker_registry",
        operation: "pull",
        image: "registry.example.com/team/app:latest",
      }),
    );
    await run(["secret://k", "--action-file", filePath]);
    expect(mockEngine.useSecret).toHaveBeenCalled();
  });

  it("--action-file with --token and --json is not a conflict: the cli caller, the JSON envelope", async () => {
    mockEngine.verifyToken.mockReturnValueOnce(tokenFixture({ scope: ["use"] }));
    const filePath = join(tempDir, "action.json");
    const action = {
      type: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: { kind: "expunge" },
    };
    writeFileSync(filePath, JSON.stringify(action));
    const outcome = await run([
      "secret://k",
      "--action-file",
      filePath,
      "--token",
      "jwt-value",
      "--json",
    ]).then(
      () => "resolved",
      (err: unknown) => err,
    );
    expect(spies.errorSpy).toHaveBeenCalledTimes(0);
    expect(outcome).toBe("resolved");
    expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(1);
    expect(mockEngine.useSecret).toHaveBeenCalledWith("secret://k", action, {
      principal_type: "agent",
      principal_id: "agent-1",
      token_id: "jti-1",
      token_expires_at: 2_000_000_000_000,
      interface: "cli",
    });
    const out = spies.logSpy.mock.calls.map((c: unknown[]) => String(c[0])).join("\n");
    expect(JSON.parse(out)).toEqual({ type: "imap", operation: "expunge", affected: 0 });
  });

  it("--action-file: an unknown key inside the action is refused, naming it", async () => {
    const filePath = join(tempDir, "action.json");
    writeFileSync(
      filePath,
      JSON.stringify({
        type: "http",
        method: "GET",
        url: "https://api.example.com/x",
        injection: { type: "bearer" },
        injecton: { type: "bearer" },
      }),
    );
    await expect(run(["secret://k", "--action-file", filePath])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('<root>: Unrecognized key: "injecton"'),
    );
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });
});

describe("secret use — --action is a closed set", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  // An unknown --action used to build an HTTP action silently, so the user saw
  // a complaint about a missing URL rather than about the flag they mistyped.
  it.each(["Process", "postgres", "HTTP", "sshh"])(
    "rejects --action %s by name instead of falling through to http",
    async (value) => {
      await expect(
        run(["secret://k", "--action", value, "--command", "/bin/true", "--env-var", "T"]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy).toHaveBeenCalledWith(
        expect.stringContaining("--action must be one of"),
      );
      expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
    },
  );

  it("still defaults to http when --action is omitted entirely", async () => {
    await run(["secret://k", "--url", "https://api.example.com/v1"]);
    expect(mockEngine.useSecret).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ type: "http" }),
      undefined,
    );
  });
});

describe("secret use — the flag refusals are INVALID_INPUT envelopes under --json", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.useSecret.mockResolvedValue({ type: "http", status: 200 });
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it.each([
    {
      label: "an unknown --action",
      flags: ["--action", "bogus"],
      message:
        '--action must be one of: http | process | mcp | database | git | ssh | smtp | imap | websocket | sftp | docker_registry (got "bogus")',
    },
    {
      label: "a non-integer --timeout-ms",
      flags: [...HTTP_ARGS, "--timeout-ms", "5s"],
      message: '--timeout-ms must be an integer (got "5s")',
    },
    {
      label: "malformed --arguments",
      flags: ["--action", "mcp", "--server", "s", "--tool", "t", "--arguments", "{"],
      message: "--arguments must be a valid JSON object",
    },
    {
      label: "a non-integer --uid",
      flags: [
        "--action",
        "imap",
        "--host",
        "imap.example.com",
        "--operation",
        "fetch",
        "--uid",
        "0x10",
      ],
      message: '--uid must be an integer (got "0x10")',
    },
  ])("refuses $label, its message unchanged", async ({ flags, message }) => {
    await expect(run(["secret://k", ...flags, "--json"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "INVALID_INPUT", message })],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.useSecret).toHaveBeenCalledTimes(0);
  });
});

describe("secret use — output shape and boundary sanitization", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  async function output(args: string[]): Promise<string> {
    await run(args);
    return spies.stdout();
  }

  it("--json prints the exact machine shape", async () => {
    mockEngine.useSecret.mockImplementation(() =>
      Promise.resolve({ type: "process", exit_code: 0, stdout: "hello\n", stderr: "" }),
    );
    const out = await output([
      "secret://k",
      "--action",
      "process",
      "--command",
      "/bin/echo",
      "--env-var",
      "T",
      "--json",
    ]);
    expect(JSON.parse(out)).toEqual({
      type: "process",
      exit_code: 0,
      stdout: "hello\n",
      stderr: "",
    });
  });

  it("without --json prints a readable summary, not JSON", async () => {
    mockEngine.useSecret.mockImplementation(() =>
      Promise.resolve({ type: "process", exit_code: 0, stdout: "hello\n", stderr: "" }),
    );
    const out = await output([
      "secret://k",
      "--action",
      "process",
      "--command",
      "/bin/echo",
      "--env-var",
      "T",
    ]);
    expect(() => JSON.parse(out)).toThrow();
    expect(out).toContain("exit_code");
    expect(out).toContain("hello");
  });

  it("applies the boundary pattern guard the REST route and MCP tool apply", async () => {
    const leaked = "Bearer abcdefghijklmnopqrstuvwxyz012345";
    mockEngine.useSecret.mockImplementation(() =>
      Promise.resolve({
        type: "http",
        status: 200,
        body: `{"echo":"${leaked}"}`,
        headers: { "x-echo": leaked },
      }),
    );
    const out = await output(["secret://k", ...HTTP_ARGS, "--json"]);
    expectAbsent(out, leaked);
    expect(out).toContain("[REDACTED]");
  });

  it("leaves benign output untouched (negative control)", async () => {
    mockEngine.useSecret.mockImplementation(() =>
      Promise.resolve({ type: "http", status: 200, body: '{"ok":true,"items":3}' }),
    );
    const out = await output(["secret://k", ...HTTP_ARGS, "--json"]);
    expect(out).toContain('{\\"ok\\":true,\\"items\\":3}');
    expect(out).not.toContain("[REDACTED]");
  });

  it("a render's status prints as its type and status", async () => {
    mockEngine.useSecret.mockImplementation(() =>
      Promise.resolve({ type: "sftp_render", status: "written" }),
    );
    const args = ["secret://k", "--action", "sftp", "--operation", "render", "--entry", "env"];
    expect(await output(args)).toBe("type    sftp_render\nstatus  written");
    spies.logSpy.mockClear();
    expect(JSON.parse(await output([...args, "--json"]))).toEqual({
      type: "sftp_render",
      status: "written",
    });
  });
});

describe("summarizeResult renders every context", () => {
  it("http keeps status and previews the body", () => {
    expect(summarizeResult({ type: "http", status: 204 })).toEqual({ type: "http", status: 204 });
    const withBody = summarizeResult({ type: "http", status: 200, body: "a".repeat(500) });
    expect(String(withBody.body)).toContain("chars total");
  });

  it("mcp reports the item count", () => {
    expect(summarizeResult({ type: "mcp", content: [{ type: "text", text: "x" }] })).toMatchObject({
      type: "mcp",
      content_items: 1,
    });
  });

  it("database reports row_count and field names", () => {
    expect(
      summarizeResult({
        type: "database",
        row_count: 1,
        rows: [{ answer: 42 }],
        fields: [{ name: "answer" }],
      }),
    ).toMatchObject({ type: "database", row_count: 1, fields: "answer" });
  });

  it("git and ssh surface the exit code", () => {
    expect(
      summarizeResult({
        type: "git",
        operation: "clone",
        exit_code: 0,
        stdout: "",
        stderr: "",
      }),
    ).toMatchObject({ type: "git", operation: "clone", exit_code: 0 });
    expect(summarizeResult({ type: "ssh", exit_code: 255, stdout: "", stderr: "" })).toMatchObject({
      type: "ssh",
      exit_code: 255,
    });
  });

  it("git ls-remote previews the listing on one line, as every output channel is previewed", () => {
    expect(
      summarizeResult({
        type: "git",
        operation: "ls-remote",
        exit_code: 0,
        stdout:
          "89e6c64ea37d3a40c03b05d08ea2c8c39c68944d\tHEAD\n" +
          "89e6c64ea37d3a40c03b05d08ea2c8c39c68944d\trefs/heads/main\n",
        stderr: "",
      }),
    ).toEqual({
      type: "git",
      operation: "ls-remote",
      exit_code: 0,
      stdout:
        "89e6c64ea37d3a40c03b05d08ea2c8c39c68944d HEAD 89e6c64ea37d3a40c03b05d08ea2c8c39c68944d refs/heads/main",
    });
  });

  it("sftp surfaces the exit code", () => {
    expect(summarizeResult({ type: "sftp", exit_code: 1, stdout: "", stderr: "" })).toMatchObject({
      type: "sftp",
      exit_code: 1,
    });
  });

  it("process surfaces the exit code and previews stdout", () => {
    expect(
      summarizeResult({ type: "process", exit_code: 3, stdout: "hello", stderr: "" }),
    ).toMatchObject({ type: "process", exit_code: 3, stdout: "hello" });
  });

  it("smtp reports the accepted count and the message id", () => {
    expect(
      summarizeResult({ type: "smtp", accepted: 2, message_id: "<m-1@example.test>" }),
    ).toMatchObject({
      type: "smtp",
      accepted: 2,
      message_id: "<m-1@example.test>",
    });
  });

  it("imap reports the operation, the uids and the message count", () => {
    expect(summarizeResult({ type: "imap", operation: "search", uids: [3, 7] })).toMatchObject({
      type: "imap",
      operation: "search",
      uids: "3, 7",
    });
    expect(
      summarizeResult({ type: "imap", operation: "fetch", messages: [{ uid: 1 }, { uid: 2 }] }),
    ).toMatchObject({ type: "imap", operation: "fetch", message_count: 2 });
  });

  it("websocket reports the close code and the message count", () => {
    expect(
      summarizeResult({ type: "websocket", messages: ["a", "b"], close_code: 1000 }),
    ).toMatchObject({
      type: "websocket",
      close_code: 1000,
      message_count: 2,
    });
  });

  it("docker_registry surfaces the operation and the exit code", () => {
    expect(
      summarizeResult({
        type: "docker_registry",
        operation: "pull",
        exit_code: 1,
        stdout: "",
        stderr: "",
      }),
    ).toMatchObject({ type: "docker_registry", operation: "pull", exit_code: 1 });
  });

  it("ssh_bootstrap reports the key and the sudoers status", () => {
    expect(
      summarizeResult({ type: "ssh_bootstrap", key: "present", sudoers: "not_asked" }),
    ).toEqual({ type: "ssh_bootstrap", key: "present", sudoers: "not_asked" });
  });

  it("sftp_render reports the status", () => {
    expect(summarizeResult({ type: "sftp_render", status: "written" })).toEqual({
      type: "sftp_render",
      status: "written",
    });
  });
});
