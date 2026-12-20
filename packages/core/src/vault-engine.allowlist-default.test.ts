import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { UseSecretAction } from "@harpoc/shared";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { VaultEngine } from "./vault-engine.js";
import type { ImapRunner, SmtpRunner } from "./vault-engine.js";
import { expectVaultError } from "@harpoc/test-utils";
import type { AuditLogger } from "./audit/audit-logger.js";
import { MockAdapter } from "./injection/__fixtures__/database-injector-doubles.js";
import { DatabaseInjector } from "./injection/database-injector.js";
import { ImapInjector } from "./injection/imap-injector.js";
import { SmtpInjector } from "./injection/smtp-injector.js";
import { useOutcomes } from "./__fixtures__/engine-seams.js";
import { internals } from "./__fixtures__/render-suite.js";

const TEST_ZONE = vi.hoisted(() => ".example.test");

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("./injection/url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/url-validator.js")>();
  return {
    ...actual,
    validateHostPort: vi.fn(async (...args: Parameters<typeof actual.validateHostPort>) =>
      args[0].endsWith(TEST_ZONE)
        ? { host: args[0], port: args[1], resolvedAddress: "203.0.113.7" }
        : actual.validateHostPort(...args),
    ),
  };
});

let tempDir: string;
let engine: VaultEngine;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-dd-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("target allowlists deny by default", () => {
  async function secret(name: string): Promise<string> {
    const created = await engine.createSecret({
      name,
      type: "api_key",
      value: new Uint8Array(Buffer.from("user:pass", "utf8")),
    });
    return created.handle;
  }

  function deniedRow(code: string, context: string): void {
    const row = engine
      .queryAudit({ eventType: AuditEventType.SECRET_USE })
      .find((e) => e.detail?.error === code);
    expect(row?.success).toBe(false);
    expect(row?.detail?.context).toBe(context);
  }

  it("http: an unconfigured secret refuses every URL", async () => {
    const handle = await secret("dd-http");
    await expectVaultError(
      () =>
        engine.useSecret(handle, {
          type: "http",
          method: "GET",
          url: "https://api.example.com/data",
          injection: { type: "bearer" },
        }),
      ErrorCode.URL_NOT_ALLOWED,
    );
    deniedRow("URL_NOT_ALLOWED", "http");
  });

  it("websocket: an unconfigured secret refuses every URL before any socket", async () => {
    const handle = await secret("dd-ws");
    await expectVaultError(
      () =>
        engine.useSecret(handle, {
          type: "websocket",
          url: "ws://127.0.0.1:1/feed",
          injection: { type: "bearer" },
        }),
      ErrorCode.URL_NOT_ALLOWED,
    );
    deniedRow("URL_NOT_ALLOWED", "websocket");
  });

  it("mcp over HTTP: an unconfigured secret refuses the configured endpoint", async () => {
    const handle = await secret("dd-mcp");
    await engine.setMcpServerConfig(handle, {
      server_name: "dd",
      transport: "http",
      protocol: "2025-11-25",
      url: "http://127.0.0.1:1/mcp",
    });
    await expectVaultError(
      () => engine.useSecret(handle, { type: "mcp", server: "dd", tool: "echo" }),
      ErrorCode.URL_NOT_ALLOWED,
    );
    deniedRow("URL_NOT_ALLOWED", "mcp");
  });

  it("database: an unconfigured secret refuses every host:port before connecting", async () => {
    const handle = await secret("dd-db");
    await expectVaultError(
      () =>
        engine.useSecret(handle, {
          type: "database",
          engine: "postgresql",
          host: "8.8.8.8",
          database: "app",
          query: "SELECT 1",
        }),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    deniedRow("HOST_NOT_ALLOWED", "database");
  });

  it("smtp: an unconfigured secret refuses every host before any socket", async () => {
    const handle = await secret("dd-smtp");
    await engine.setConnectionConfig(handle, { mail: { tls: false } });
    await expectVaultError(
      () =>
        engine.useSecret(handle, {
          type: "smtp",
          host: "127.0.0.1",
          port: 2525,
          security: "tls",
          from: "a@example.com",
          to: ["b@example.com"],
          subject: "x",
          text: "y",
        }),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    deniedRow("HOST_NOT_ALLOWED", "smtp");
  });

  it("imap: an unconfigured secret refuses every host before any socket", async () => {
    const handle = await secret("dd-imap");
    await engine.setConnectionConfig(handle, { mail: { tls: {} } });
    await expectVaultError(
      () =>
        engine.useSecret(handle, {
          type: "imap",
          host: "127.0.0.1",
          port: 993,
          mailbox: "INBOX",
          operation: { kind: "search", unseen: true },
        }),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    deniedRow("HOST_NOT_ALLOWED", "imap");
  });
});

interface ContextCase {
  defaultPort: number;
  otherPort: number;
  action: (host: string, port?: number) => UseSecretAction;
  failedDetail: (host: string, port: number) => Record<string, unknown>;
}

const CONTEXTS: Record<"database" | "smtp" | "imap", ContextCase> = {
  database: {
    defaultPort: 5432,
    otherPort: 5433,
    action: (host, port) => ({
      type: "database",
      engine: "postgresql",
      host,
      ...(port === undefined ? {} : { port }),
      database: "app",
      query: "SELECT 1",
    }),
    failedDetail: (host, port) => ({
      context: "database",
      engine: "postgresql",
      database: "app",
      host,
      port,
      error: ErrorCode.HOST_NOT_ALLOWED,
    }),
  },
  smtp: {
    defaultPort: 465,
    otherPort: 587,
    action: (host, port) => ({
      type: "smtp",
      host,
      ...(port === undefined ? {} : { port }),
      security: "tls",
      from: "a@example.com",
      to: ["b@example.com"],
      subject: "x",
      text: "y",
    }),
    failedDetail: (host, port) => ({
      context: "smtp",
      host,
      port,
      from: "a@example.com",
      recipients: ["b@example.com"],
      attachment_paths: [],
      attachment_total_bytes: 0,
      error: ErrorCode.HOST_NOT_ALLOWED,
    }),
  },
  imap: {
    defaultPort: 993,
    otherPort: 143,
    action: (host, port) => ({
      type: "imap",
      host,
      ...(port === undefined ? {} : { port }),
      mailbox: "INBOX",
      operation: { kind: "search", unseen: true },
    }),
    failedDetail: (host, port) => ({
      context: "imap",
      host,
      port,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 0,
      error: ErrorCode.HOST_NOT_ALLOWED,
    }),
  },
};

const BARE_ENTRIES = [
  ["a bare host", "target.example.test", "target.example.test"],
  ["a bare address", "127.0.0.1", "127.0.0.1"],
  ["a *. pattern", "*.example.test", "target.example.test"],
] as const;

const ENGINE_BARE_CASES = (["database", "smtp", "imap"] as const).flatMap((context) =>
  BARE_ENTRIES.map(([label, entry, host]) => [context, label, entry, host] as const),
);

interface InjectorSeats {
  auditLogger: AuditLogger;
  databaseInjector: DatabaseInjector;
  smtpInjector: SmtpRunner;
  imapInjector: ImapRunner;
}

/** The three injectors with their real allowlist and floor, each ending at a double that records the port it is handed. */
function installDialRecorders(e: VaultEngine): number[] {
  const dialled: number[] = [];
  const seats = internals<InjectorSeats>(e);
  const sql = new MockAdapter({ rows: [] });
  const connect = sql.connect.bind(sql);
  sql.connect = (opts) => {
    dialled.push(opts.port);
    return connect(opts);
  };
  seats.databaseInjector = new DatabaseInjector(seats.auditLogger, { postgresql: sql });
  seats.smtpInjector = new SmtpInjector({
    sendSmtp: (opts) => {
      dialled.push(opts.port);
      return Promise.resolve({ accepted: opts.envelope.recipients.length, messageId: null });
    },
  });
  seats.imapInjector = new ImapInjector({
    connectImap: (opts) => {
      dialled.push(opts.port);
      return Promise.resolve({
        select: () => Promise.resolve({ exists: 0 }),
        searchUids: () => Promise.resolve([]),
        fetch: () => Promise.resolve([]),
        store: () => Promise.resolve(0),
        move: () => Promise.resolve(0),
        copy: () => Promise.resolve(0),
        expunge: () => Promise.resolve(0),
        logout: () => Promise.resolve(),
      });
    },
  });
  return dialled;
}

describe("a bare entry admits a database, smtp or imap target at its context's default port alone", () => {
  async function allowedSecret(name: string, entry: string): Promise<string> {
    const created = await engine.createSecret({
      name,
      type: "api_key",
      value: new Uint8Array(Buffer.from("user:pass", "utf8")),
    });
    await engine.setInjectionPolicy(created.handle, { host_allowlist: [entry] });
    return created.handle;
  }

  it.each(ENGINE_BARE_CASES)(
    "%s at its default port, through %s: served, one successful row",
    async (context, _label, entry, host) => {
      const { defaultPort, action } = CONTEXTS[context];
      const handle = await allowedSecret(`bare-${context}`, entry);
      const dialled = installDialRecorders(engine);
      await engine.useSecret(handle, action(host));
      await engine.useSecret(handle, action(host, defaultPort));
      expect(dialled).toStrictEqual([defaultPort, defaultPort]);
      expect(useOutcomes(engine).map((row) => row.success)).toStrictEqual([true, true]);
    },
  );

  it.each(ENGINE_BARE_CASES)(
    "%s at another port, through %s: HOST_NOT_ALLOWED in today's words, exactly one failed row, nothing dialled",
    async (context, _label, entry, host) => {
      const { otherPort, action, failedDetail } = CONTEXTS[context];
      const handle = await allowedSecret(`bare-${context}`, entry);
      const dialled = installDialRecorders(engine);
      const err = await expectVaultError(
        () => engine.useSecret(handle, action(host, otherPort)),
        ErrorCode.HOST_NOT_ALLOWED,
      );
      expect(err.message).toBe(`Host not in secret allowlist: ${host}:${String(otherPort)}`);
      expect(dialled).toStrictEqual([]);
      expect(useOutcomes(engine)).toStrictEqual([
        { success: false, detail: failedDetail(host, otherPort) },
      ]);
    },
  );

  it.each(["database", "smtp", "imap"] as const)(
    "%s at another port through a host:port entry beside the bare one: served at that port",
    async (context) => {
      const { otherPort, action } = CONTEXTS[context];
      const host = "target.example.test";
      const created = await engine.createSecret({
        name: `named-${context}`,
        type: "api_key",
        value: new Uint8Array(Buffer.from("user:pass", "utf8")),
      });
      await engine.setInjectionPolicy(created.handle, {
        host_allowlist: [host, `${host}:${String(otherPort)}`],
      });
      const dialled = installDialRecorders(engine);
      await engine.useSecret(created.handle, action(host, otherPort));
      expect(dialled).toStrictEqual([otherPort]);
      expect(useOutcomes(engine).map((row) => row.success)).toStrictEqual([true]);
    },
  );
});
