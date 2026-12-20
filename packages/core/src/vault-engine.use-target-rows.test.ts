import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ConnectionConfig, UseSecretAction } from "@harpoc/shared";
import { ErrorCode, VaultError, vaultText } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import type { ImapRunner, SmtpRunner } from "./vault-engine.js";
import type { AuditLogger } from "./audit/audit-logger.js";
import { MockAdapter } from "./injection/__fixtures__/database-injector-doubles.js";
import { DatabaseInjector } from "./injection/database-injector.js";
import { ImapInjector } from "./injection/imap-injector.js";
import { SmtpInjector } from "./injection/smtp-injector.js";
import { useOutcomes } from "./__fixtures__/engine-seams.js";
import { internals } from "./__fixtures__/render-suite.js";

const RESOLVED = vi.hoisted(() => ["target.example.test", "mail.example.com"]);

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("./injection/url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/url-validator.js")>();
  return {
    ...actual,
    validateHostPort: vi.fn(async (...args: Parameters<typeof actual.validateHostPort>) =>
      RESOLVED.includes(args[0])
        ? { host: args[0], port: args[1], resolvedAddress: "203.0.113.7" }
        : actual.validateHostPort(...args),
    ),
  };
});

let tempDir: string;
let engine: VaultEngine;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-tr-${Date.now()}-${Math.random().toString(36).slice(2)}`);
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

const HOST = "target.example.test";

interface InjectorSeats {
  auditLogger: AuditLogger;
  databaseInjector: DatabaseInjector;
  smtpInjector: SmtpRunner;
  imapInjector: ImapRunner;
}

/** The three injectors with their real split, allowlist and floor, each ending at a double that records the port it dials and, where `fail` is set, fails there as a refused connect does. */
function installDials(e: VaultEngine, fail: boolean): number[] {
  const dialled: number[] = [];
  const seats = internals<InjectorSeats>(e);
  const sql = new MockAdapter(fail ? { connectError: new Error("connect refused") } : { rows: [] });
  const connect = sql.connect.bind(sql);
  sql.connect = (opts) => {
    dialled.push(opts.port);
    return connect(opts);
  };
  seats.databaseInjector = new DatabaseInjector(seats.auditLogger, { postgresql: sql });
  seats.smtpInjector = new SmtpInjector({
    sendSmtp: (opts) => {
      dialled.push(opts.port);
      if (fail)
        return Promise.reject(VaultError.smtpDeliveryFailed(vaultText`target.example.test`));
      return Promise.resolve({ accepted: opts.envelope.recipients.length, messageId: null });
    },
  });
  seats.imapInjector = new ImapInjector({
    connectImap: (opts) => {
      dialled.push(opts.port);
      if (fail) {
        return Promise.reject(
          VaultError.imapOperationFailed(vaultText`target.example.test`, vaultText`connect`),
        );
      }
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

async function secretFor(
  name: string,
  hostAllowlist: string[],
  connection?: ConnectionConfig,
): Promise<string> {
  const created = await engine.createSecret({
    name,
    type: "api_key",
    value: new Uint8Array(Buffer.from("user:pass", "utf8")),
  });
  await engine.setInjectionPolicy(created.handle, { host_allowlist: hostAllowlist });
  if (connection !== undefined) await engine.setConnectionConfig(created.handle, connection);
  return created.handle;
}

type Target = { host: string; port?: unknown };

interface ContextCase {
  action: (target: Target) => UseSecretAction;
  detail: Record<string, unknown>;
  dialFailure: ErrorCode;
}

const CONTEXTS: Record<"database" | "smtp" | "imap", ContextCase> = {
  database: {
    action: (target) =>
      ({
        type: "database",
        engine: "postgresql",
        database: "app",
        query: "SELECT 1",
        ...target,
      }) as UseSecretAction,
    detail: { context: "database", engine: "postgresql", database: "app" },
    dialFailure: ErrorCode.DB_CONNECTION_FAILED,
  },
  smtp: {
    action: (target) =>
      ({
        type: "smtp",
        security: "tls",
        from: "a@example.com",
        to: ["b@example.com"],
        subject: "x",
        text: "y",
        ...target,
      }) as UseSecretAction,
    detail: {
      context: "smtp",
      from: "a@example.com",
      recipients: ["b@example.com"],
      attachment_paths: [],
      attachment_total_bytes: 0,
    },
    dialFailure: ErrorCode.SMTP_DELIVERY_FAILED,
  },
  imap: {
    action: (target) =>
      ({
        type: "imap",
        mailbox: "INBOX",
        operation: { kind: "search", unseen: true },
        ...target,
      }) as UseSecretAction,
    detail: { context: "imap", mailbox: "INBOX", operation: "search", uid_count: 0 },
    dialFailure: ErrorCode.IMAP_OPERATION_FAILED,
  },
};

const NAMED = ["database", "smtp", "imap"] as const;

describe("a database, SMTP or IMAP row names the target as sent and the port a dial uses", () => {
  it.each(NAMED)(
    "%s served at a port the host embeds: one successful row with host whole and that port",
    async (context) => {
      const { action, detail } = CONTEXTS[context];
      const handle = await secretFor(`served-${context}`, [`${HOST}:2600`]);
      const dialled = installDials(engine, false);
      await engine.useSecret(handle, action({ host: `${HOST}:2600` }));
      expect(dialled).toStrictEqual([2600]);
      expect(useOutcomes(engine)).toStrictEqual([
        {
          success: true,
          detail: {
            ...detail,
            host: `${HOST}:2600`,
            port: 2600,
            ...(context === "database" ? { row_count: 0, truncated: false } : {}),
          },
        },
      ]);
    },
  );

  it.each(NAMED)(
    "%s failed at the dial of a sent port over an embedded one: one failed row with host whole and the sent port",
    async (context) => {
      const { action, detail, dialFailure } = CONTEXTS[context];
      const handle = await secretFor(`dial-${context}`, [`${HOST}:2700`]);
      const dialled = installDials(engine, true);
      await expectVaultError(
        () => engine.useSecret(handle, action({ host: `${HOST}:2600`, port: 2700 })),
        dialFailure,
      );
      expect(dialled).toStrictEqual([2700]);
      expect(useOutcomes(engine)).toStrictEqual([
        {
          success: false,
          detail: { ...detail, host: `${HOST}:2600`, port: 2700, error: dialFailure },
        },
      ]);
    },
  );

  it.each(NAMED)(
    "%s refused by the allowlist at a sent port: one failed row with the host as sent and that port, nothing dialled",
    async (context) => {
      const { action, detail } = CONTEXTS[context];
      const handle = await secretFor(`refused-${context}`, [`${HOST}:2600`]);
      const dialled = installDials(engine, false);
      await expectVaultError(
        () => engine.useSecret(handle, action({ host: HOST, port: 2700 })),
        ErrorCode.HOST_NOT_ALLOWED,
      );
      expect(dialled).toStrictEqual([]);
      expect(useOutcomes(engine)).toStrictEqual([
        {
          success: false,
          detail: { ...detail, host: HOST, port: 2700, error: ErrorCode.HOST_NOT_ALLOWED },
        },
      ]);
    },
  );

  it("database refused for a sent port the test refuses: one failed row with the host as sent and no port", async () => {
    const handle = await secretFor("port-database", [HOST, `${HOST}:2600`]);
    const dialled = installDials(engine, false);
    await expectVaultError(
      () =>
        engine.useSecret(handle, CONTEXTS.database.action({ host: `${HOST}:2600`, port: "2600" })),
      ErrorCode.INVALID_DATABASE_CONFIG,
    );
    expect(dialled).toStrictEqual([]);
    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: false,
        detail: {
          ...CONTEXTS.database.detail,
          host: `${HOST}:2600`,
          error: ErrorCode.INVALID_DATABASE_CONFIG,
        },
      },
    ]);
  });

  it.each(["smtp", "imap"] as const)(
    "%s refused at the door for a sent port the test refuses: INVALID_INPUT and no row",
    async (context) => {
      const handle = await secretFor(`port-${context}`, [HOST, `${HOST}:2600`]);
      const dialled = installDials(engine, false);
      await expectVaultError(
        () => engine.useSecret(handle, CONTEXTS[context].action({ host: HOST, port: "2600" })),
        ErrorCode.INVALID_INPUT,
      );
      expect(dialled).toStrictEqual([]);
      expect(useOutcomes(engine)).toStrictEqual([]);
    },
  );

  it("an SMTP use of mail.example.com:465 at port 2525 names 2525, the port the send dialled", async () => {
    const handle = await secretFor("smtp-2525", ["mail.example.com:2525"]);
    const dialled = installDials(engine, false);
    await engine.useSecret(
      handle,
      CONTEXTS.smtp.action({ host: "mail.example.com:465", port: 2525 }),
    );
    expect(dialled).toStrictEqual([2525]);
    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: true,
        detail: { ...CONTEXTS.smtp.detail, host: "mail.example.com:465", port: 2525 },
      },
    ]);
  });

  it("an SMTP use of mail.example.com:465 at port 2525 refused under the bare host names 2525 on the engine's failed row", async () => {
    const handle = await secretFor("smtp-2525-bare", ["mail.example.com"]);
    const dialled = installDials(engine, false);
    await expectVaultError(
      () =>
        engine.useSecret(
          handle,
          CONTEXTS.smtp.action({ host: "mail.example.com:465", port: 2525 }),
        ),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(dialled).toStrictEqual([]);
    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: false,
        detail: {
          ...CONTEXTS.smtp.detail,
          host: "mail.example.com:465",
          port: 2525,
          error: ErrorCode.HOST_NOT_ALLOWED,
        },
      },
    ]);
  });
});

describe("the engine's own failed mail rows name the port a dial would use", () => {
  it("smtp: STARTTLS under the mail config's tls: false, the engine's guard row names the default 587", async () => {
    const handle = await secretFor("guard-smtp", [HOST], { mail: { tls: false } });
    const dialled = installDials(engine, false);
    await expectVaultError(
      () =>
        engine.useSecret(
          handle,
          CONTEXTS.smtp.action({ host: HOST, security: "starttls" } as Target),
        ),
      ErrorCode.INVALID_INPUT,
    );
    expect(dialled).toStrictEqual([]);
    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: false,
        detail: { ...CONTEXTS.smtp.detail, host: HOST, port: 587, error: ErrorCode.INVALID_INPUT },
      },
    ]);
  });

  it("imap: the mail config's tls: false, the engine's guard row names the port the host embeds", async () => {
    const handle = await secretFor("guard-imap-tls", [`${HOST}:2600`], { mail: { tls: false } });
    const dialled = installDials(engine, false);
    await expectVaultError(
      () => engine.useSecret(handle, CONTEXTS.imap.action({ host: `${HOST}:2600` })),
      ErrorCode.INVALID_INPUT,
    );
    expect(dialled).toStrictEqual([]);
    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: false,
        detail: {
          ...CONTEXTS.imap.detail,
          host: `${HOST}:2600`,
          port: 2600,
          error: ErrorCode.INVALID_INPUT,
        },
      },
    ]);
  });

  it("imap: an operation its kind's schema refuses, the engine's guard row names the default 993", async () => {
    const handle = await secretFor("guard-imap-op", [HOST]);
    const dialled = installDials(engine, false);
    await expectVaultError(
      () =>
        engine.useSecret(
          handle,
          CONTEXTS.imap.action({
            host: HOST,
            operation: { kind: "fetch", uids: [], parts: "envelope" },
          } as Target),
        ),
      ErrorCode.INVALID_INPUT,
    );
    expect(dialled).toStrictEqual([]);
    expect(useOutcomes(engine)).toStrictEqual([
      {
        success: false,
        detail: {
          context: "imap",
          host: HOST,
          port: 993,
          mailbox: "INBOX",
          operation: "fetch",
          uid_count: 0,
          error: ErrorCode.INVALID_INPUT,
        },
      },
    ]);
  });
});
