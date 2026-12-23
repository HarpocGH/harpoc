import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, UseSecretAction } from "@harpoc/shared";
import { AuditEventType, ErrorCode, injectionPolicyInputSchema, VaultError } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import {
  nonReadAuditCount,
  registerAgents,
  storeConfigBlob,
  storeInjectionPolicyBlob,
  storeOf,
  useOutcomes,
} from "./__fixtures__/engine-seams.js";
import { decryptedAads, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import { internals as internalsOf, unparsed } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import { ENTRY, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import { BLOCK, BOOT, KEY_A } from "./injection/__fixtures__/ssh-public-keys.js";
import type { ImapClientLike } from "./injection/imap-injector.js";
import { ImapInjector } from "./injection/imap-injector.js";
import type { ImapConnectOptions } from "./injection/mail/imap-client.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

let tempDir: string;
let engine: VaultEngine;

beforeEach(() => {
  tempDir = join(
    tmpdir(),
    `harpoc-use-before-decrypt-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

async function initWithSecret(name: string, value: string): Promise<void> {
  await engine.initVault("password");
  await engine.createSecret({
    name,
    type: "api_key",
    value: new Uint8Array(Buffer.from(value)),
  });
}

interface EngineInternals {
  secretManager: {
    getSecretValue: (handle: string) => Promise<Uint8Array>;
    resolveHandle: (handle: string) => Promise<unknown>;
    findByHandle: (handle: string) => Promise<unknown[]>;
    assertUsable: (...args: unknown[]) => void;
  };
  loadInjectionPolicy: (...args: unknown[]) => unknown;
  auditLogger: {
    log: (row: { eventType: AuditEventType; use?: { recorded: boolean } }) => number;
  };
  assertDockerIsolationAllowed: (...args: unknown[]) => void;
  httpInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
  smtpInjector: { run: (...args: unknown[]) => Promise<unknown> };
  imapInjector: ImapInjector;
  dockerExecutor: (...args: unknown[]) => Promise<unknown>;
}

const HANDLE = "secret://k";

const internals = (): EngineInternals => internalsOf<EngineInternals>(engine);

describe("useSecret — the door", () => {
  beforeEach(async () => {
    await initWithSecret("k", "value-for-no-injector");
  });

  it("refuses an action that is no object before the handle is read, with no row", async () => {
    const resolveHandle = vi.spyOn(internals().secretManager, "resolveHandle");
    try {
      for (const action of [null, undefined, 5, "http", []]) {
        const before = nonReadAuditCount(engine);
        const err = await expectVaultError(
          () => engine.useSecret(HANDLE, unparsed(action)),
          ErrorCode.INVALID_INPUT,
        );
        expect(err.message).toBe("action must be an object");
        expect(nonReadAuditCount(engine)).toBe(before);
      }
      expect(resolveHandle).toHaveBeenCalledTimes(0);
    } finally {
      resolveHandle.mockRestore();
    }
  });

  it("refuses it the same way for a handle that does not resolve", async () => {
    const before = nonReadAuditCount(engine);
    const err = await expectVaultError(
      () => engine.useSecret("secret://nope", unparsed(null)),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe("action must be an object");
    expect(nonReadAuditCount(engine)).toBe(before);
  });

  it("refuses a type that names no context before the decrypt, with no row", async () => {
    const resolveHandle = vi.spyOn(internals().secretManager, "resolveHandle");
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      const before = nonReadAuditCount(engine);
      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, unparsed({ type: "ftp" })),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe("Unsupported action type: ftp");
      expect(resolveHandle).toHaveBeenCalledTimes(0);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      expect(nonReadAuditCount(engine)).toBe(before);
    } finally {
      resolveHandle.mockRestore();
      getSecretValue.mockRestore();
    }
  });

  it("refuses operation beside a command before the handle is read, with no row", async () => {
    const resolveHandle = vi.spyOn(internals().secretManager, "resolveHandle");
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      const before = nonReadAuditCount(engine);
      const err = await expectVaultError(
        () =>
          engine.useSecret(
            HANDLE,
            unparsed({
              type: "ssh",
              operation: "bootstrap",
              host: "h",
              user: "u",
              public_key: KEY_A,
              command: "id",
            }),
          ),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(
        "an ssh bootstrap takes type, operation, host, user, port, public_key and sudoers alone",
      );
      expect(resolveHandle).toHaveBeenCalledTimes(0);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      expect(nonReadAuditCount(engine)).toBe(before);
    } finally {
      resolveHandle.mockRestore();
      getSecretValue.mockRestore();
    }
  });

  it("a locked vault answers VAULT_LOCKED first", async () => {
    await engine.lock();
    await expectVaultError(() => engine.useSecret(HANDLE, unparsed(null)), ErrorCode.VAULT_LOCKED);
  });

  it("a well-formed action passes the door and reaches its context's own refusal", async () => {
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      await expectVaultError(
        () =>
          engine.useSecret(
            HANDLE,
            unparsed({
              type: "process",
              command: "harpoc-no-such-binary",
              env_var: "TOKEN",
            }),
          ),
        ErrorCode.COMMAND_NOT_ALLOWED,
      );
      expect(getSecretValue).toHaveBeenCalledTimes(1);
    } finally {
      getSecretValue.mockRestore();
    }
  });
});

function answering(
  fields: Record<string, unknown>,
  key: string,
  first: unknown,
  then: unknown,
): { action: UseSecretAction; reads: () => number } {
  let reads = 0;
  const action = Object.defineProperty({ ...fields }, key, {
    enumerable: true,
    get: () => {
      reads += 1;
      return reads === 1 ? first : then;
    },
  });
  return { action: unparsed(action), reads: () => reads };
}

type SmtpRun = EngineInternals["smtpInjector"]["run"];

const SMTP_SEND = {
  type: "smtp",
  host: "smtp.example.com",
  from: "ops@example.com",
  to: ["dev@example.com"],
  subject: "s",
  text: "t",
};
const SMTP_EXECUTION = {
  result: { type: "smtp", accepted: 1, message_id: "<m@harpoc>" },
  auditDetails: {
    host: "smtp.example.com",
    from: "ops@example.com",
    recipients: ["dev@example.com"],
    attachment_paths: [],
    attachment_total_bytes: 0,
  },
};

describe("useSecret — the action copied at the door", () => {
  beforeEach(async () => {
    await initWithSecret("k", "value-for-no-injector");
  });

  it("a Proxy as the action is refused at the door, without a row", async () => {
    const guard = vi.spyOn(internals(), "assertDockerIsolationAllowed");
    try {
      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, unparsed(new Proxy({ type: "http" }, {}))),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe("action must be plain data");
      expect(useOutcomes(engine)).toHaveLength(0);
      expect(guard).toHaveBeenCalledTimes(0);
    } finally {
      guard.mockRestore();
    }
  });

  it("an action that answers http to the guard and docker_registry to the dispatch runs as what the door read", async () => {
    const dockerExecutor = vi.fn();
    internals().dockerExecutor = dockerExecutor;
    const { action, reads } = answering(
      {
        method: "GET",
        url: "https://api.example.com/",
        operation: "pull",
        image: "registry.example.com/app:1",
      },
      "type",
      "http",
      "docker_registry",
    );

    await expectVaultError(() => engine.useSecret(HANDLE, action), ErrorCode.URL_NOT_ALLOWED);

    expect(dockerExecutor).toHaveBeenCalledTimes(0);
    expect(reads()).toBe(1);
  });

  it("an http url is matched and sent from one read", async () => {
    await engine.setInjectionPolicy(HANDLE, { url_allowlist: ["https://api.example.com/*"] });
    const executeWithSecret = vi.fn<EngineInternals["httpInjector"]["executeWithSecret"]>(() =>
      Promise.resolve({ type: "http", status: 200 }),
    );
    internals().httpInjector = { executeWithSecret };
    const { action, reads } = answering(
      { type: "http", method: "GET", injection: { type: "bearer" } },
      "url",
      "https://api.example.com/ok",
      "https://evil.example.com/collect",
    );

    await engine.useSecret(HANDLE, action);

    expect(executeWithSecret).toHaveBeenCalledTimes(1);
    expect(executeWithSecret.mock.calls[0]?.[0]).toMatchObject({
      url: "https://api.example.com/ok",
    });
    expect(reads()).toBe(1);
  });

  it("smtp's security is judged and recorded from one read", async () => {
    await engine.setConnectionConfig(HANDLE, { mail: { tls: false } });
    const run = vi.fn<SmtpRun>(() => Promise.resolve(SMTP_EXECUTION));
    internals().smtpInjector = { run };
    const { action, reads } = answering(SMTP_SEND, "security", "tls", "starttls");

    await engine.useSecret(HANDLE, action);

    expect(run).toHaveBeenCalledTimes(1);
    expect(run.mock.calls[0]?.[0]).toMatchObject({ security: "tls" });
    expect(useOutcomes(engine)).toStrictEqual([
      {
        detail: { context: "smtp", ...SMTP_EXECUTION.auditDetails, tls_opt_out: true },
        success: true,
      },
    ]);
    expect(reads()).toBe(1);
  });

  it("timeout_ms is judged and run from one read", async () => {
    const run = vi.fn<SmtpRun>(() => Promise.resolve(SMTP_EXECUTION));
    internals().smtpInjector = { run };
    const { action, reads } = answering(SMTP_SEND, "timeout_ms", 1000, 999_999_999);

    await engine.useSecret(HANDLE, action);

    expect(run).toHaveBeenCalledTimes(1);
    expect(run.mock.calls[0]?.[0]).toMatchObject({ timeout_ms: 1000 });
    expect(reads()).toBe(1);
  });

  it("a locked vault answers VAULT_LOCKED before the copy", async () => {
    await engine.lock();
    await expectVaultError(
      () => engine.useSecret(HANDLE, unparsed(new Proxy({ type: "http" }, {}))),
      ErrorCode.VAULT_LOCKED,
    );
  });

  it("a string as smtp bcc is refused at the door", async () => {
    const run = vi.fn<SmtpRun>(() => Promise.resolve(SMTP_EXECUTION));
    internals().smtpInjector = { run };

    const err = await expectVaultError(
      () => engine.useSecret(HANDLE, unparsed({ ...SMTP_SEND, bcc: "audit@example.com" })),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toBe("smtp to, cc and bcc must be arrays of strings");
    expect(useOutcomes(engine)).toHaveLength(0);
    expect(run).toHaveBeenCalledTimes(0);
  });
});

type ConnectImap = (opts: ImapConnectOptions) => Promise<ImapClientLike>;

/** An imap injector whose client is a spy that refuses every connect. */
function spiedImapClient(): ReturnType<typeof vi.fn<ConnectImap>> {
  const connectImap = vi.fn<ConnectImap>(() => Promise.reject(new Error("the client was reached")));
  internals().imapInjector = new ImapInjector({ connectImap });
  return connectImap;
}

const IMAP_SEARCH = {
  type: "imap",
  host: "imap.example.com",
  mailbox: "INBOX",
  operation: { kind: "search" },
};
const TO_EMPTY = "smtp to must name at least one recipient";
const SECURITY = "smtp security must be tls or starttls";
const MAILBOX = "imap mailbox must be a string of 1 to 255 characters";
const PORT = "port must be an integer from 1 to 65535";
const REFUSED_PORTS: ReadonlyArray<readonly [string, unknown]> = [
  ['the string "5433"', "5433"],
  ["0", 0],
  ["65536", 65_536],
  ["22.5", 22.5],
  ["an object", { port: 993 }],
];

const MAIL_DOOR: ReadonlyArray<readonly [string, Record<string, unknown>, string]> = [
  ["an smtp action without to", { ...SMTP_SEND, to: undefined }, TO_EMPTY],
  ["an smtp to that is empty", { ...SMTP_SEND, to: [] }, TO_EMPTY],
  [
    "an smtp to that is empty beside a cc",
    { ...SMTP_SEND, to: [], cc: ["cc@example.com"] },
    TO_EMPTY,
  ],
  ["an smtp security of plain", { ...SMTP_SEND, security: "plain" }, SECURITY],
  ["an smtp security that is a number", { ...SMTP_SEND, security: 5 }, SECURITY],
  ["an imap mailbox that is empty", { ...IMAP_SEARCH, mailbox: "" }, MAILBOX],
  ["an imap mailbox of 256 characters", { ...IMAP_SEARCH, mailbox: "m".repeat(256) }, MAILBOX],
  ["an imap mailbox that is a number", { ...IMAP_SEARCH, mailbox: 5 }, MAILBOX],
  ...REFUSED_PORTS.flatMap(([label, port]) => [
    [`an smtp port that is ${label}`, { ...SMTP_SEND, port }, PORT] as const,
    [`an imap port that is ${label}`, { ...IMAP_SEARCH, port }, PORT] as const,
  ]),
];

describe("useSecret — the mail door", () => {
  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
  });

  it.each(MAIL_DOOR)(
    "%s is refused INVALID_INPUT in its words before the handle is read: no row, nothing decrypted",
    async (_label, action, text) => {
      const resolveHandle = vi.spyOn(internals().secretManager, "resolveHandle");
      try {
        const before = nonReadAuditCount(engine);
        resetDecrypted();
        const err = await expectVaultError(
          () => engine.useSecret("secret://mail", unparsed(action)),
          ErrorCode.INVALID_INPUT,
        );
        expect(err.message).toBe(text);
        expect(decryptedAads()).toEqual([]);
        expect(nonReadAuditCount(engine)).toBe(before);
        expect(resolveHandle).toHaveBeenCalledTimes(0);
      } finally {
        resolveHandle.mockRestore();
      }
    },
  );

  it("a null port is not sent: it passes the door, is decrypted and reaches its context's own refusal", async () => {
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      resetDecrypted();
      await expectVaultError(
        () => engine.useSecret("secret://mail", unparsed({ ...SMTP_SEND, port: null })),
        ErrorCode.HOST_NOT_ALLOWED,
      );
      expect(getSecretValue).toHaveBeenCalledTimes(1);
      expect(decryptedAads().length).toBeGreaterThan(0);
    } finally {
      getSecretValue.mockRestore();
    }
  });
});

const OPERATION_REFUSALS: ReadonlyArray<readonly [string, Record<string, unknown>, string]> = [
  [
    "a search whose since is a date Date reads",
    { kind: "search", since: "1 Aug 2026" },
    "imap operation since must be a date written YYYY-MM-DD",
  ],
  [
    "a search whose unseen is a string",
    { kind: "search", unseen: "yes" },
    "imap operation unseen must be a boolean",
  ],
  [
    "a fetch with 101 uids",
    { kind: "fetch", uids: Array.from({ length: 101 }, (_, i) => i + 1), parts: "envelope" },
    "imap operation uids must be an array of 1 to 100 positive integers",
  ],
  [
    "a fetch whose parts are unknown",
    { kind: "fetch", uids: [1], parts: "body" },
    "imap operation parts must be envelope, headers, text or full",
  ],
  [
    "a store adding \\Draft",
    { kind: "store", uids: [1], add_flags: ["\\Draft"] },
    "imap operation add_flags and remove_flags must be arrays of \\Seen, \\Flagged, \\Answered and \\Deleted",
  ],
  [
    "a move whose target_mailbox has 256 characters",
    { kind: "move", uids: [1], target_mailbox: "a".repeat(256) },
    "imap operation target_mailbox must be a string of 1 to 255 characters",
  ],
];

/** An imap action the mail secret's policy admits, so that a use past the guard reaches the client. */
const IMAP_ADMITTED = { ...IMAP_SEARCH, host: "127.0.0.1" };

describe("useSecret — an imap operation's field its kind's schema refuses", () => {
  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
    await engine.setInjectionPolicy("secret://mail", { host_allowlist: ["127.0.0.1:993"] });
  });

  it.each(OPERATION_REFUSALS)(
    "%s is refused INVALID_INPUT in its field's words before the decrypt, with one failed row, and never reaches the client",
    async (_label, operation, text) => {
      const connectImap = spiedImapClient();
      const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
      try {
        let thrown: unknown;
        try {
          await engine.useSecret("secret://mail", unparsed({ ...IMAP_ADMITTED, operation }));
        } catch (err) {
          thrown = err;
        }
        expect(connectImap).toHaveBeenCalledTimes(0);
        expect(getSecretValue).toHaveBeenCalledTimes(0);
        expect(thrown).toBeInstanceOf(VaultError);
        expect((thrown as VaultError).code).toBe(ErrorCode.INVALID_INPUT);
        expect((thrown as VaultError).message).toBe(text);
        expect(useOutcomes(engine)).toStrictEqual([
          {
            detail: {
              context: "imap",
              host: "127.0.0.1",
              port: 993,
              mailbox: "INBOX",
              operation: operation.kind,
              uid_count: 0,
              error: ErrorCode.INVALID_INPUT,
            },
            success: false,
          },
        ]);
      } finally {
        getSecretValue.mockRestore();
      }
    },
  );

  it("a well-formed operation passes the guard, is decrypted and reaches the client once", async () => {
    const connectImap = spiedImapClient();
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      await expectVaultError(
        () =>
          engine.useSecret(
            "secret://mail",
            unparsed({ ...IMAP_ADMITTED, operation: { kind: "fetch", uids: [1], parts: "full" } }),
          ),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(getSecretValue).toHaveBeenCalledTimes(1);
      expect(connectImap).toHaveBeenCalledTimes(1);
    } finally {
      getSecretValue.mockRestore();
    }
  });
});

const IMAP = {
  type: "imap",
  host: "imap.example.com",
  port: 993,
  mailbox: "INBOX",
};
const IMAP_REFUSAL = "imap operation must be an object with a supported kind";

describe("useSecret — an imap operation the vault cannot serve", () => {
  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
  });

  it("an imap action without operation is refused before the decrypt with one failed row", async () => {
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      const err = await expectVaultError(
        () => engine.useSecret("secret://mail", unparsed(IMAP)),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(IMAP_REFUSAL);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "imap",
        host: "imap.example.com",
        port: 993,
        mailbox: "INBOX",
        uid_count: 0,
        error: ErrorCode.INVALID_INPUT,
      });
    } finally {
      getSecretValue.mockRestore();
    }
  });

  it("a kind outside the six is refused before the decrypt, and the row names it", async () => {
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://mail", unparsed({ ...IMAP, operation: { kind: "delete" } })),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(IMAP_REFUSAL);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      expect(useOutcomes(engine)).toHaveLength(1);
      expect(useOutcomes(engine)[0]?.detail).toStrictEqual({
        context: "imap",
        host: "imap.example.com",
        port: 993,
        mailbox: "INBOX",
        operation: "delete",
        uid_count: 0,
        error: ErrorCode.INVALID_INPUT,
      });
    } finally {
      getSecretValue.mockRestore();
    }
  });

  it("the mail TLS opt-out's refusal keeps its place ahead of it", async () => {
    await engine.setConnectionConfig("secret://mail", { mail: { tls: false } });
    const err = await expectVaultError(
      () => engine.useSecret("secret://mail", unparsed(IMAP)),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toContain("implicit-TLS-only");
    expect(useOutcomes(engine)).toHaveLength(1);
    expect(useOutcomes(engine)[0]?.detail).not.toHaveProperty("operation");
  });
});

const STARTTLS = {
  type: "smtp",
  host: "smtp.example.com",
  security: "starttls",
  from: "ops@example.com",
  subject: "s",
  text: "t",
};

describe("useSecret — the STARTTLS refusal of a malformed smtp action", () => {
  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
    await engine.setConnectionConfig("secret://mail", { mail: { tls: false } });
  });

  it("is refused with one failed row whatever the attachments look like", async () => {
    const shapes = [
      { to: ["dev@example.com"] },
      { to: ["dev@example.com"], attachments: "x" },
      { to: ["dev@example.com"], attachments: [null] },
    ];
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      for (const shape of shapes) {
        const err = await expectVaultError(
          () => engine.useSecret("secret://mail", unparsed({ ...STARTTLS, ...shape })),
          ErrorCode.INVALID_INPUT,
        );
        expect(err.message).toContain("STARTTLS cannot honor");
      }
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      expect(useOutcomes(engine, false)).toHaveLength(shapes.length);
    } finally {
      getSecretValue.mockRestore();
    }
  });

  it("recipients that are no arrays of strings never reach it: the door refuses them without a row", async () => {
    const shapes = [
      { to: 5 },
      { to: "dev@example.com" },
      { to: ["dev@example.com", 5] },
      { to: ["dev@example.com"], cc: 5 },
      { to: ["dev@example.com"], cc: "cc@example.com" },
      { to: ["dev@example.com"], bcc: {} },
    ];
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      for (const shape of shapes) {
        const err = await expectVaultError(
          () => engine.useSecret("secret://mail", unparsed({ ...STARTTLS, ...shape })),
          ErrorCode.INVALID_INPUT,
        );
        expect(err.message).toBe("smtp to, cc and bcc must be arrays of strings");
      }
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      expect(useOutcomes(engine)).toHaveLength(0);
    } finally {
      getSecretValue.mockRestore();
    }
  });

  it("the row names what has its schema's type and nothing else", async () => {
    await expectVaultError(
      () =>
        engine.useSecret(
          "secret://mail",
          unparsed({
            ...STARTTLS,
            to: ["dev@example.com"],
            attachments: [null, { path: "/tmp/a.txt" }, { path: 5 }],
          }),
        ),
      ErrorCode.INVALID_INPUT,
    );
    expect(useOutcomes(engine)[0]?.detail).toStrictEqual({
      context: "smtp",
      host: "smtp.example.com",
      port: 587,
      from: "ops@example.com",
      recipients: ["dev@example.com"],
      attachment_paths: ["/tmp/a.txt"],
      attachment_total_bytes: 0,
      error: ErrorCode.INVALID_INPUT,
    });
  });
});

const BOOTSTRAP_ONLY =
  "Use refused: the secret holds an ssh bootstrap block and serves the ssh bootstrap alone";
const RENDER_ONLY = "Use refused: the secret holds a render entry and serves the sftp render alone";
const PROCESS = { type: "process", command: "harpoc-no-such-binary", env_var: "TOKEN" };

const EVERY_OTHER_ACTION = [
  {
    type: "http",
    method: "GET",
    url: "https://api.example.com/",
    injection: { type: "bearer" },
  },
  PROCESS,
  { type: "mcp", server: "docs", tool: "search" },
  {
    type: "database",
    engine: "postgresql",
    host: "db.example.com",
    database: "app",
    query: "SELECT 1",
  },
  { type: "git", operation: "clone", repository: "https://git.example.com/o/r.git" },
  { type: "ssh", host: "h1.example", user: "ubuntu", command: "uptime" },
  {
    type: "smtp",
    host: "smtp.example.com",
    from: "ops@example.com",
    to: ["dev@example.com"],
    subject: "s",
    text: "t",
  },
  { type: "imap", host: "imap.example.com", mailbox: "INBOX", operation: { kind: "search" } },
  { type: "websocket", url: "wss://ws.example.com/", injection: { type: "bearer" } },
  { type: "sftp", host: "h1.example", user: "ubuntu", operation: "list", remote_path: "/srv" },
  { type: "docker_registry", operation: "pull", image: "registry.example.com/app:1" },
  {
    type: "sftp",
    host: "h1.example",
    user: "ubuntu",
    operation: "bootstrap",
    remote_path: "/srv",
  },
];

describe("useSecret — a secret with the bootstrap block serves the bootstrap alone", () => {
  let password: string;

  beforeEach(async () => {
    password = randomBytes(18).toString("base64url");
    await initWithSecret("k", password);
    await engine.setInjectionPolicy(HANDLE, { ssh_bootstrap: BLOCK });
  });

  it.each(EVERY_OTHER_ACTION)(
    "every other action is refused before the decrypt with one failed row — $type (case %#)",
    async (action) => {
      const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
      try {
        const err = await expectVaultError(
          () => engine.useSecret(HANDLE, unparsed(action)),
          ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
        );
        expectAbsent(err.message, password);
        expect(err.message).toBe(BOOTSTRAP_ONLY);
        expect(getSecretValue).toHaveBeenCalledTimes(0);
        const rows = useOutcomes(engine);
        expect(rows).toHaveLength(1);
        expect(rows[0]?.success).toBe(false);
        expect(rows[0]?.detail).toStrictEqual({
          handle: HANDLE,
          context: action.type,
          error: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
        });
      } finally {
        getSecretValue.mockRestore();
      }
    },
  );

  it("the status answers first", async () => {
    await engine.revokeSecret(HANDLE);
    await expectVaultError(
      () =>
        engine.useSecret(
          HANDLE,
          unparsed({ type: "process", command: "harpoc-no-such-binary", env_var: "TOKEN" }),
        ),
      ErrorCode.SECRET_REVOKED,
    );
    const rows = useOutcomes(engine);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail).toStrictEqual({
      handle: HANDLE,
      context: "process",
      error: ErrorCode.SECRET_REVOKED,
    });
  });
});

describe("useSecret — a secret with a render entry serves the render alone", () => {
  let value: string;

  beforeEach(async () => {
    value = randomBytes(18).toString("base64url");
    await initWithSecret("k", value);
    await engine.setInjectionPolicy(HANDLE, keyPolicy([ENTRY]));
  });

  it.each([
    ...EVERY_OTHER_ACTION,
    BOOT,
    { ...PROCESS, operation: "render" },
    {
      type: "sftp",
      host: "h1.example",
      user: "ubuntu",
      operation: "upload",
      remote_path: "/srv/a.txt",
      local_path: "/tmp/a.txt",
    },
    {
      type: "sftp",
      host: "h1.example",
      user: "ubuntu",
      operation: "download",
      remote_path: "/srv/a.txt",
      local_path: "/tmp/a.txt",
    },
  ])(
    "every other action is refused before the decrypt with one failed row — $type (case %#)",
    async (action) => {
      const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
      try {
        const err = await expectVaultError(
          () => engine.useSecret(HANDLE, unparsed(action)),
          ErrorCode.RENDER_ONLY_KEY,
        );
        expectAbsent(err.message, value);
        expect(err.message).toBe(RENDER_ONLY);
        expect(getSecretValue).toHaveBeenCalledTimes(0);
        const rows = useOutcomes(engine);
        expect(rows).toHaveLength(1);
        expect(rows[0]?.success).toBe(false);
        expect(rows[0]?.detail).toStrictEqual({
          handle: HANDLE,
          context: action.type,
          error: ErrorCode.RENDER_ONLY_KEY,
        });
      } finally {
        getSecretValue.mockRestore();
      }
    },
  );

  it("the status answers first", async () => {
    await engine.revokeSecret(HANDLE);
    await expectVaultError(
      () => engine.useSecret(HANDLE, unparsed(PROCESS)),
      ErrorCode.SECRET_REVOKED,
    );
    const rows = useOutcomes(engine);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail).toStrictEqual({
      handle: HANDLE,
      context: "process",
      error: ErrorCode.SECRET_REVOKED,
    });
  });

  it("a stored policy with a block and an entry serves nothing", async () => {
    storeInjectionPolicyBlob(
      engine,
      await engine.resolveSecretId(HANDLE),
      injectionPolicyInputSchema.parse({ ...keyPolicy([ENTRY]), ssh_bootstrap: BLOCK }),
    );
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    try {
      const refused = await expectVaultError(
        () => engine.useSecret(HANDLE, unparsed(PROCESS)),
        ErrorCode.RENDER_ONLY_KEY,
      );
      expect(refused.message).toBe(RENDER_ONLY);
      const blocked = await expectVaultError(
        () =>
          engine.useSecret(HANDLE, unparsed({ type: "sftp", operation: "render", entry: "env" })),
        ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED,
      );
      expect(blocked.message).toBe(BOOTSTRAP_ONLY);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
      expect(useOutcomes(engine)).toStrictEqual([
        {
          detail: { handle: HANDLE, context: "sftp", error: ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED },
          success: false,
        },
        {
          detail: { handle: HANDLE, context: "process", error: ErrorCode.RENDER_ONLY_KEY },
          success: false,
        },
      ]);
    } finally {
      getSecretValue.mockRestore();
    }
  });
});

describe("useSecret — a raw throw before the decrypt", () => {
  const ACTION = unparsed({
    type: "http",
    method: "GET",
    url: "https://api.example.com/",
  });
  const FAILED = {
    handle: HANDLE,
    context: "http",
    error: ErrorCode.INTERNAL_ERROR,
  };
  const TOKEN_CALLER: CallerContext = {
    principal_type: "agent",
    principal_id: "bob",
    interface: "rest",
  };

  beforeEach(async () => {
    await initWithSecret("k", "value-for-no-injector");
  });

  async function refusedInternally(): Promise<void> {
    const err = await expectVaultError(
      () => engine.useSecret(HANDLE, ACTION),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe("the use failed unexpectedly");
    const rows = useOutcomes(engine);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail).toStrictEqual(FAILED);
    expect(JSON.stringify(rows)).not.toContain("raw-marker");
  }

  it("a raw throw while the handle is resolved leaves one row", async () => {
    const spy = vi
      .spyOn(internals().secretManager, "resolveHandle")
      .mockRejectedValue(new Error("raw-marker"));
    try {
      await refusedInternally();
    } finally {
      spy.mockRestore();
    }
  });

  it("a raw throw while the resolution's error is concealed leaves one row", async () => {
    const resolve = vi
      .spyOn(internals().secretManager, "resolveHandle")
      .mockRejectedValue(new VaultError(ErrorCode.AMBIGUOUS_HANDLE, `Ambiguous handle: ${HANDLE}`));
    const lookup = vi
      .spyOn(internals().secretManager, "findByHandle")
      .mockRejectedValue(new Error("raw-marker"));
    try {
      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, ACTION, TOKEN_CALLER),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe("the use failed unexpectedly");
      const rows = useOutcomes(engine);
      expect(rows).toStrictEqual([
        {
          detail: {
            handle: HANDLE,
            context: "http",
            error: ErrorCode.AMBIGUOUS_HANDLE,
            interface: "rest",
          },
          success: false,
        },
      ]);
      expect(JSON.stringify(rows)).not.toContain("raw-marker");
    } finally {
      lookup.mockRestore();
      resolve.mockRestore();
    }
  });

  it("a raw throw before the decrypt leaves one row and no raw text", async () => {
    const getSecretValue = vi.spyOn(internals().secretManager, "getSecretValue");
    const spy = vi.spyOn(internals(), "loadInjectionPolicy").mockImplementation(() => {
      throw new TypeError("raw-marker");
    });
    try {
      await refusedInternally();
      const { id } = (await internals().secretManager.resolveHandle(HANDLE)) as { id: string };
      const [row] = engine.queryAudit({ eventType: AuditEventType.SECRET_USE });
      expect(row?.secret_id).toBe(id);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
    } finally {
      spy.mockRestore();
      getSecretValue.mockRestore();
    }
  });

  it("a raw throw in the status block leaves one row", async () => {
    const spy = vi.spyOn(internals().secretManager, "assertUsable").mockImplementation(() => {
      throw new Error("raw-marker");
    });
    try {
      await refusedInternally();
    } finally {
      spy.mockRestore();
    }
  });

  it("a raw throw in the value block leaves one row", async () => {
    const spy = vi
      .spyOn(internals().secretManager, "getSecretValue")
      .mockRejectedValue(new Error("raw-marker"));
    try {
      await refusedInternally();
    } finally {
      spy.mockRestore();
    }
  });

  it("a VaultError of the policy's load passes untouched after one failed secret.use row with its code", async () => {
    const fault = VaultError.vaultCorrupted("policy");
    const spy = vi.spyOn(internals(), "loadInjectionPolicy").mockImplementation(() => {
      throw fault;
    });
    try {
      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, ACTION),
        ErrorCode.VAULT_CORRUPTED,
      );
      expect(Object.is(err, fault)).toBe(true);
      expect(useOutcomes(engine)).toStrictEqual([
        {
          detail: { handle: HANDLE, context: "http", error: ErrorCode.VAULT_CORRUPTED },
          success: false,
        },
      ]);
    } finally {
      spy.mockRestore();
    }
  });

  it("a VaultError of the policy's load whose row cannot be written leaves as the audit failure", async () => {
    const policy = vi.spyOn(internals(), "loadInjectionPolicy").mockImplementation(() => {
      throw VaultError.vaultCorrupted("policy");
    });
    const insert = vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementation(() => {
      throw new Error("audit unavailable");
    });
    try {
      await expectUnwritten(() => engine.useSecret(HANDLE, ACTION));
    } finally {
      insert.mockRestore();
      policy.mockRestore();
    }
    expect(useOutcomes(engine)).toHaveLength(0);
  });

  it("a row write that fails leaves as the audit failure, never raw", async () => {
    const policy = vi.spyOn(internals(), "loadInjectionPolicy").mockImplementation(() => {
      throw new TypeError("raw-marker");
    });
    const insert = vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementation(() => {
      throw new Error("audit unavailable");
    });
    try {
      const err = await expectVaultError(
        () => engine.useSecret(HANDLE, ACTION),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(err.message).toBe("the audit write failed unexpectedly");
    } finally {
      insert.mockRestore();
      policy.mockRestore();
    }
  });
});

describe("useSecret — a stored connection or MCP server config that does not parse, at each load of a use", () => {
  const BOB: CallerContext = { principal_type: "agent", principal_id: "bob", interface: "rest" };
  const MAIL = { from: "a@example.com", to: ["b@example.com"], subject: "s", text: "t" };
  const LOADS: {
    load: string;
    kind: "mcp" | "connection";
    /** Whether the load stands behind the decrypt, on a use that is open. */
    open: boolean;
    action: Record<string, unknown> & { type: string };
  }[] = [
    {
      load: "the http arm's",
      kind: "connection",
      open: true,
      action: { type: "http", method: "GET", url: "https://api.example.com/" },
    },
    {
      load: "the database arm's",
      kind: "connection",
      open: true,
      action: {
        type: "database",
        engine: "postgres",
        host: "db.example.com",
        database: "app",
        query: "select 1",
      },
    },
    {
      load: "the ssh arm's",
      kind: "connection",
      open: true,
      action: { type: "ssh", host: "h.example.com", user: "u", command: "id" },
    },
    {
      load: "the git arm's",
      kind: "connection",
      open: true,
      action: { type: "git", operation: "ls-remote", url: "https://git.example.com/r.git" },
    },
    {
      load: "the smtp arm's, on implicit TLS",
      kind: "connection",
      open: true,
      action: { type: "smtp", host: "smtp.example.com", security: "tls", ...MAIL },
    },
    {
      load: "the smtp guard's before the decrypt, on STARTTLS",
      kind: "connection",
      open: false,
      action: { type: "smtp", host: "smtp.example.com", security: "starttls", ...MAIL },
    },
    {
      load: "the imap guard's before the decrypt",
      kind: "connection",
      open: false,
      action: { type: "imap", host: "imap.example.com", operation: { kind: "search" } },
    },
    {
      load: "the sftp arm's",
      kind: "connection",
      open: true,
      action: {
        type: "sftp",
        operation: "list",
        host: "h.example.com",
        user: "u",
        remote_path: "/srv",
      },
    },
    {
      load: "the mcp arm's, of the MCP server config",
      kind: "mcp",
      open: true,
      action: { type: "mcp", server: "github-mcp", tool: "echo" },
    },
  ];
  let id: string;

  beforeEach(async () => {
    await initWithSecret("k", "value-for-no-injector");
    id = await engine.resolveSecretId(HANDLE);
    await engine.setInjectionPolicy(HANDLE, { url_allowlist: ["https://api.example.com/*"] });
    registerAgents(engine, "bob");
    engine.grantPolicy(
      { secretId: id, principalType: "agent", principalId: "bob", permissions: ["use"] },
      "test-admin",
    );
  });

  it.each(LOADS)(
    "$load load: the use throws VAULT_CORRUPTED in the loader's text after exactly one failed secret.use row, which marks the use where one is open",
    async ({ kind, open, action }) => {
      storeConfigBlob(engine, kind, id, "not json");
      const log = vi.spyOn(internals().auditLogger, "log");
      try {
        const err = await expectVaultError(
          () => engine.useSecret(HANDLE, unparsed(action), BOB),
          ErrorCode.VAULT_CORRUPTED,
        );

        const config = kind === "mcp" ? "MCP server config" : "Connection config";
        expect(err.message).toBe(`Vault corrupted: ${config} for secret ${id} is not JSON`);
        expect(
          engine
            .queryAudit({ eventType: AuditEventType.SECRET_USE })
            .map((row) => [
              row.success,
              row.secret_id,
              row.principal_type,
              row.principal_id,
              row.detail,
            ]),
        ).toStrictEqual([
          [
            false,
            id,
            "agent",
            "bob",
            {
              handle: HANDLE,
              context: action.type,
              error: ErrorCode.VAULT_CORRUPTED,
              interface: "rest",
            },
          ],
        ]);
        expect(
          log.mock.calls
            .filter(([row]) => row.eventType === AuditEventType.SECRET_USE)
            .map(([row]) => row.use?.recorded === true),
        ).toStrictEqual([open]);
      } finally {
        log.mockRestore();
      }
    },
  );
});
