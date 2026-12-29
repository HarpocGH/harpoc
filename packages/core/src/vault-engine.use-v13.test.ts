import { randomInt } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { connect as tlsConnect } from "node:tls";
import type { SecureContextOptions } from "node:tls";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  ConnectionConfig,
  DockerRegistryAction,
  DockerResult,
  ImapAction,
  InjectionPolicy,
  SftpAction,
  SftpResult,
  SmtpAction,
  UseSecretAction,
  WebsocketAction,
  WebsocketResult,
} from "@harpoc/shared";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import { expectAbsent, expectVaultError, pqPeerOptions } from "@harpoc/test-utils";
import type { PqPeer } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { VaultEngine } from "./vault-engine.js";
import type { ImapRunner, SmtpRunner } from "./vault-engine.js";
import type { AuditLogger } from "./audit/audit-logger.js";
import { MockAdapter } from "./injection/__fixtures__/database-injector-doubles.js";
import { DatabaseInjector } from "./injection/database-injector.js";
import type { DockerExecution } from "./injection/docker/docker-injector.js";
import { startFakeWsServer } from "./injection/__fixtures__/fake-ws-server.js";
import type { FsIsolationMechanism } from "./injection/fs-isolation.js";
import type { ImapClientLike, ImapExecution, ImapOAuth } from "./injection/imap-injector.js";
import { ImapInjector } from "./injection/imap-injector.js";
import { startFakeImap } from "./injection/mail/__fixtures__/fake-imap-server.js";
import { startFakeSmtp } from "./injection/mail/__fixtures__/fake-smtp-server.js";
import type { ImapConnectOptions } from "./injection/mail/imap-client.js";
import type { SmtpSendOptions } from "./injection/mail/smtp-client.js";
import type { NetworkIsolationMechanism } from "./injection/network-isolation.js";
import { pinnedPost } from "./injection/pinned-post.js";
import type { SftpExecution } from "./injection/sftp-injector.js";
import type { MailTlsConfig, SmtpExecution, SmtpOAuth } from "./injection/smtp-injector.js";
import { SmtpInjector } from "./injection/smtp-injector.js";
import type { WebsocketExecution } from "./injection/websocket-injector.js";
import type { TreeKillMechanism } from "./injection/win32-job-wrapper.js";
import { storeOf, useOutcomes } from "./__fixtures__/engine-seams.js";
import { internals as internalsOf } from "./__fixtures__/render-suite.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

vi.mock("./injection/pinned-post.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/pinned-post.js")>();
  return { ...actual, pinnedPost: vi.fn(actual.pinnedPost) };
});

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, connect: vi.fn(actual.connect) };
});

let tempDir: string;
let engine: VaultEngine;

beforeEach(() => {
  tempDir = join(tmpdir(), `harpoc-v13-${Date.now()}-${Math.random().toString(36).slice(2)}`);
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

// ---------------------------------------------------------------------------
// Fakes for the four v1.3 dispatch seams (smtp, imap, websocket, sftp). The
// engine holds each injector as a field re-read on every `assertUnlocked`, so
// a test installs its fake after unlock exactly as the real injector would
// have been installed.
// ---------------------------------------------------------------------------

interface SmtpCall {
  action: SmtpAction;
  secretValue: string;
  policy: InjectionPolicy;
  connection: MailTlsConfig | undefined;
  oauth: SmtpOAuth | undefined;
}

interface ImapCall {
  action: ImapAction;
  secretValue: string;
  policy: InjectionPolicy;
  connection: MailTlsConfig | undefined;
  oauth: ImapOAuth | undefined;
}

interface WsCall {
  action: WebsocketAction;
  secretValue: string;
  policy: InjectionPolicy;
}

interface SftpCall {
  action: SftpAction;
  secretValue: string;
  policy: InjectionPolicy;
  connection: ConnectionConfig | undefined;
}

interface DockerCall {
  action: DockerRegistryAction;
  secretValue: string;
  policy: InjectionPolicy;
}

interface Seams {
  smtp: SmtpCall[];
  imap: ImapCall[];
  websocket: WsCall[];
  sftp: SftpCall[];
  docker: DockerCall[];
}

type SmtpOutcome = SmtpExecution | (() => never);
// The wire-shaped half only: `sanitized` is supplied separately by
// `SeamOutcomes.imapSanitized`, mirroring how sftp/docker carry the flag.
type ImapOutcome = Omit<ImapExecution, "sanitized"> | (() => never);
type WsOutcome = WebsocketResult | (() => never);
type SftpOutcome = SftpResult | (() => never);
type DockerOutcome = DockerResult | (() => never);

function resolveOutcome<T>(outcome: T | (() => never)): T {
  if (typeof outcome === "function") return (outcome as () => never)();
  return outcome;
}

/** The one engine internal the hoist pins directly: the value-decrypt call. */
interface EngineInternals {
  secretManager: { getSecretValue: (handle: string) => Promise<Uint8Array> };
}

interface EngineSeams {
  smtpInjector: { run: (...args: unknown[]) => Promise<SmtpExecution> };
  imapInjector: { run: (...args: unknown[]) => Promise<ImapExecution> };
  websocketExecutor: (...args: unknown[]) => Promise<WebsocketExecution>;
  sftpExecutor: (...args: unknown[]) => Promise<SftpExecution>;
  dockerExecutor: (...args: unknown[]) => Promise<DockerExecution>;
  processInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
  databaseInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
  sshInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
  gitInjector: { executeWithSecret: (...args: unknown[]) => Promise<unknown> };
}

/**
 * Outcomes for the seams a test drives. The five v1.3 seams take a result or a
 * throwing function; the four pre-v1.3 injector seams are installed only when
 * a test supplies a throw for them, so every other test keeps the real ones.
 */
interface SeamOutcomes {
  smtp?: SmtpOutcome;
  imap?: ImapOutcome;
  imapSanitized?: boolean;
  websocket?: WsOutcome;
  wsSanitized?: boolean;
  sftp?: SftpOutcome;
  sftpSanitized?: boolean;
  sftpDescendantSweep?: { killed: number; failed: boolean };
  sftpTreeKill?: TreeKillMechanism;
  sftpStrictTreeExit?: boolean;
  sftpIsolationMechanism?: NetworkIsolationMechanism;
  sftpFsIsolationMechanism?: FsIsolationMechanism;
  docker?: DockerOutcome;
  dockerSanitized?: boolean;
  dockerDescendantSweep?: { killed: number; failed: boolean };
  dockerTreeKill?: TreeKillMechanism;
  dockerStrictTreeExit?: boolean;
  process?: () => never;
  database?: () => never;
  ssh?: () => never;
  git?: () => never;
}

/**
 * Replace all five v1.3 seams with recording fakes, plus any pre-v1.3 injector
 * seam the test supplies a throw for; returns the call log.
 */
function installSeams(e: VaultEngine, outcomes: SeamOutcomes): Seams {
  const calls: Seams = { smtp: [], imap: [], websocket: [], sftp: [], docker: [] };
  const seams = internalsOf<EngineSeams>(e);

  seams.smtpInjector = {
    run: async (...args: unknown[]) => {
      calls.smtp.push({
        action: args[0] as SmtpAction,
        secretValue: args[1] as string,
        policy: args[2] as InjectionPolicy,
        connection: args[3] as MailTlsConfig | undefined,
        oauth: args[4] as SmtpOAuth | undefined,
      });
      return resolveOutcome(
        outcomes.smtp ?? {
          result: { type: "smtp", accepted: 1, message_id: "<vault@harpoc>" },
          auditDetails: {
            host: "smtp.example.com",
            from: "ops@example.com",
            recipients: ["ops@example.com"],
            attachment_paths: [],
            attachment_total_bytes: 0,
          },
        },
      );
    },
  };

  seams.imapInjector = {
    run: async (...args: unknown[]) => {
      calls.imap.push({
        action: args[0] as ImapAction,
        secretValue: args[1] as string,
        policy: args[2] as InjectionPolicy,
        connection: args[3] as MailTlsConfig | undefined,
        oauth: args[4] as ImapOAuth | undefined,
      });
      const execution: Omit<ImapExecution, "sanitized"> = resolveOutcome(
        outcomes.imap ?? {
          result: { type: "imap", operation: "search", uids: [7] },
          auditDetails: {
            host: "imap.example.com",
            mailbox: "INBOX",
            operation: "search",
            uid_count: 1,
          },
        },
      );
      return { ...execution, sanitized: outcomes.imapSanitized ?? false };
    },
  };

  seams.websocketExecutor = async (...args: unknown[]) => {
    calls.websocket.push({
      action: args[0] as WebsocketAction,
      secretValue: Buffer.from(args[1] as Uint8Array).toString("utf8"),
      policy: args[2] as InjectionPolicy,
    });
    const result: WebsocketResult = resolveOutcome(
      outcomes.websocket ?? { type: "websocket", messages: ["pong"], close_code: 1000 },
    );
    return { result, sanitized: outcomes.wsSanitized ?? false };
  };

  seams.sftpExecutor = async (...args: unknown[]) => {
    calls.sftp.push({
      action: args[0] as SftpAction,
      secretValue: Buffer.from(args[1] as Uint8Array).toString("utf8"),
      policy: args[2] as InjectionPolicy,
      connection: args[3] as ConnectionConfig | undefined,
    });
    const result: SftpResult = resolveOutcome(
      outcomes.sftp ?? { type: "sftp", exit_code: 0, stdout: "", stderr: "" },
    );
    return {
      result,
      sanitized: outcomes.sftpSanitized ?? false,
      ...(outcomes.sftpDescendantSweep ? { descendantSweep: outcomes.sftpDescendantSweep } : {}),
      ...(outcomes.sftpTreeKill ? { treeKill: outcomes.sftpTreeKill } : {}),
      ...(outcomes.sftpStrictTreeExit ? { strictTreeExit: true } : {}),
      ...(outcomes.sftpIsolationMechanism
        ? { isolationMechanism: outcomes.sftpIsolationMechanism }
        : {}),
      ...(outcomes.sftpFsIsolationMechanism
        ? { fsIsolationMechanism: outcomes.sftpFsIsolationMechanism }
        : {}),
    };
  };

  seams.dockerExecutor = async (...args: unknown[]) => {
    calls.docker.push({
      action: args[0] as DockerRegistryAction,
      secretValue: Buffer.from(args[1] as Uint8Array).toString("utf8"),
      policy: args[2] as InjectionPolicy,
    });
    const result: DockerResult = resolveOutcome(
      outcomes.docker ?? {
        type: "docker_registry",
        operation: "pull",
        exit_code: 0,
        stdout: "",
        stderr: "",
      },
    );
    return {
      result,
      sanitized: outcomes.dockerSanitized ?? false,
      ...(outcomes.dockerDescendantSweep
        ? { descendantSweep: outcomes.dockerDescendantSweep }
        : {}),
      ...(outcomes.dockerTreeKill ? { treeKill: outcomes.dockerTreeKill } : {}),
      ...(outcomes.dockerStrictTreeExit ? { strictTreeExit: true } : {}),
    };
  };

  if (outcomes.process) seams.processInjector = { executeWithSecret: outcomes.process };
  if (outcomes.database) seams.databaseInjector = { executeWithSecret: outcomes.database };
  if (outcomes.ssh) seams.sshInjector = { executeWithSecret: outcomes.ssh };
  if (outcomes.git) seams.gitInjector = { executeWithSecret: outcomes.git };

  return calls;
}

async function initWithSecret(name: string, value: string): Promise<void> {
  await engine.initVault("password");
  await engine.createSecret({
    name,
    type: "api_key",
    value: new Uint8Array(Buffer.from(value)),
  });
}

const SMTP_ACTION: SmtpAction = {
  type: "smtp",
  host: "smtp.example.com",
  security: "tls",
  from: "ops@example.com",
  to: ["dev@example.com"],
  subject: "build finished",
  text: "green",
};

const IMAP_ACTION: ImapAction = {
  type: "imap",
  host: "imap.example.com",
  port: 993,
  mailbox: "INBOX",
  operation: { kind: "search", unseen: true },
};

const SFTP_ACTION: SftpAction = {
  type: "sftp",
  host: "deploy.example.com",
  user: "deploy",
  operation: "list",
  remote_path: "/srv/reports",
};

const WS_ACTION: WebsocketAction = {
  type: "websocket",
  url: "wss://stream.example.com/feed",
  injection: { type: "bearer" },
  message: "ping",
};
const ACCESS_TOKEN_PREFIX = "ya29.";
const SMTP_ACCESS_TOKEN = `${ACCESS_TOKEN_PREFIX}smtp-access-token`;
const IMAP_ACCESS_TOKEN = `${ACCESS_TOKEN_PREFIX}imap-access-token`;
const ROTATED_REFRESH_TOKEN = "rt-rotated";
const ROTATED_ACCESS_TOKEN = `${ACCESS_TOKEN_PREFIX}rotated-access-token`;

// ---------------------------------------------------------------------------
// SMTP
// ---------------------------------------------------------------------------

describe("useSecret (smtp) — engine dispatch", () => {
  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
  });

  it("dispatches to the SMTP injector and returns the smtp envelope", async () => {
    const calls = installSeams(engine, {});

    const res = await engine.useSecret("secret://mail", SMTP_ACTION);

    expect(calls.smtp).toHaveLength(1);
    expect(calls.smtp[0]?.secretValue).toBe("ops@example.com:mailpass");
    expect(calls.smtp[0]?.oauth).toBeUndefined();
    expect(res).toEqual({ type: "smtp", accepted: 1, message_id: "<vault@harpoc>" });
  });

  it("hands the stored injection policy to the SMTP injector", async () => {
    await engine.setInjectionPolicy("secret://mail", {
      smtp_recipient_allowlist: ["dev@example.com"],
    });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://mail", SMTP_ACTION);

    expect(calls.smtp).toHaveLength(1);
    expect(calls.smtp[0]?.policy.smtp_recipient_allowlist).toEqual(["dev@example.com"]);
  });

  it("writes a successful secret.use row carrying the smtp details", async () => {
    installSeams(engine, {
      smtp: {
        result: { type: "smtp", accepted: 2, message_id: "<id@harpoc>" },
        auditDetails: {
          host: "smtp.example.com",
          from: "ops@example.com",
          recipients: ["dev@example.com", "qa@example.com"],
          attachment_paths: ["/srv/report.pdf"],
          attachment_total_bytes: 4096,
        },
      },
    });

    await engine.useSecret("secret://mail", SMTP_ACTION);

    const rows = useOutcomes(engine, true);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      context: "smtp",
      host: "smtp.example.com",
      from: "ops@example.com",
      recipients: ["dev@example.com", "qa@example.com"],
      attachment_paths: ["/srv/report.pdf"],
      attachment_total_bytes: 4096,
    });
  });

  it("threads the connection mail group's CA pin to the injector", async () => {
    await engine.setConnectionConfig("secret://mail", { mail: { tls: { ca: "-----CA-----" } } });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://mail", SMTP_ACTION);

    expect(calls.smtp[0]?.connection).toEqual({ tls: { ca: "-----CA-----" } });
  });

  it("honors the mail TLS opt-out and records tls_opt_out in the use row", async () => {
    await engine.setConnectionConfig("secret://mail", { mail: { tls: false } });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://mail", SMTP_ACTION);

    expect(calls.smtp[0]?.connection).toEqual({ tls: false });
    expect(useOutcomes(engine, true)[0]?.detail?.tls_opt_out).toBe(true);
  });

  it("omits tls_opt_out when TLS is in force", async () => {
    installSeams(engine, {});
    await engine.useSecret("secret://mail", SMTP_ACTION);
    expect(useOutcomes(engine, true)[0]?.detail).not.toHaveProperty("tls_opt_out");
  });

  it("writes a failed secret.use row naming the attempted attachments on a denial", async () => {
    installSeams(engine, {
      smtp: () => {
        throw VaultError.recipientNotAllowed("leak@evil.example");
      },
    });

    await expect(
      engine.useSecret("secret://mail", {
        ...SMTP_ACTION,
        attachments: [{ path: "/srv/report.pdf" }],
      }),
    ).rejects.toMatchObject({ code: ErrorCode.RECIPIENT_NOT_ALLOWED });

    const rows = useOutcomes(engine, false);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      context: "smtp",
      host: "smtp.example.com",
      port: 465,
      from: "ops@example.com",
      recipients: ["dev@example.com"],
      // Sizes are only known once the injector has read the files; a denial
      // names what was attempted, with the result-derived counter at zero.
      attachment_paths: ["/srv/report.pdf"],
      attachment_total_bytes: 0,
      error: ErrorCode.RECIPIENT_NOT_ALLOWED,
    });
  });

  it("maps a raw filesystem error out of the injector to a path-free VaultError", async () => {
    installSeams(engine, {
      smtp: () => {
        throw Object.assign(
          new Error("ENOENT: no such file or directory, stat '/home/agent/.ssh/id_ed25519'"),
          { code: "ENOENT" },
        );
      },
    });

    const err = await expectVaultError(
      () =>
        engine.useSecret("secret://mail", {
          ...SMTP_ACTION,
          attachments: [{ path: "/home/agent/.ssh/id_ed25519" }],
        }),
      ErrorCode.FILE_IO_ERROR,
    );

    expect(err.message).not.toContain("id_ed25519");
    expect(useOutcomes(engine, false)[0]?.detail?.error).toBe(ErrorCode.FILE_IO_ERROR);
  });

  it("refuses an allowlisted private target SSRF_BLOCKED in the real injector, unsent, and audits it", async () => {
    await engine.setInjectionPolicy("secret://mail", { host_allowlist: ["10.0.0.1"] });
    const sends: SmtpSendOptions[] = [];
    internalsOf<{ smtpInjector: SmtpRunner }>(engine).smtpInjector = new SmtpInjector({
      sendSmtp: (opts) => {
        sends.push(opts);
        return Promise.resolve({ accepted: 1, messageId: null });
      },
    });

    await expectVaultError(
      () => engine.useSecret("secret://mail", { ...SMTP_ACTION, host: "10.0.0.1" }),
      ErrorCode.SSRF_BLOCKED,
    );

    expect(sends).toEqual([]);
    expect(useOutcomes(engine, false)).toEqual([
      {
        success: false,
        detail: {
          context: "smtp",
          host: "10.0.0.1",
          port: 465,
          from: "ops@example.com",
          recipients: ["dev@example.com"],
          attachment_paths: [],
          attachment_total_bytes: 0,
          error: ErrorCode.SSRF_BLOCKED,
        },
      },
    ]);
  });

  it("refuses an allowlisted IPv6 literal host INVALID_INPUT in the real injector, unsent, with one failed row", async () => {
    await engine.setInjectionPolicy("secret://mail", { host_allowlist: ["[::1]"] });
    const sends: SmtpSendOptions[] = [];
    internalsOf<{ smtpInjector: SmtpRunner }>(engine).smtpInjector = new SmtpInjector({
      sendSmtp: (opts) => {
        sends.push(opts);
        return Promise.resolve({ accepted: 1, messageId: null });
      },
    });

    await expectVaultError(
      () => engine.useSecret("secret://mail", { ...SMTP_ACTION, host: "[::1]" }),
      ErrorCode.INVALID_INPUT,
    );

    expect(sends).toEqual([]);
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "smtp",
          host: "[::1]",
          from: "ops@example.com",
          recipients: ["dev@example.com"],
          attachment_paths: [],
          attachment_total_bytes: 0,
          error: ErrorCode.INVALID_INPUT,
        },
      },
    ]);
  });

  it("an unparsed action without security on a secret whose mail config says tls: false goes over the plaintext leg, its row stamped tls_opt_out", async () => {
    await engine.setInjectionPolicy("secret://mail", { host_allowlist: ["127.0.0.1"] });
    await engine.setConnectionConfig("secret://mail", { mail: { tls: false } });
    const sends: SmtpSendOptions[] = [];
    internalsOf<{ smtpInjector: SmtpRunner }>(engine).smtpInjector = new SmtpInjector({
      sendSmtp: (opts) => {
        sends.push(opts);
        return Promise.resolve({ accepted: 1, messageId: null });
      },
    });

    await engine.useSecret("secret://mail", {
      ...SMTP_ACTION,
      host: "127.0.0.1",
      security: undefined,
    } as unknown as SmtpAction);

    expect(sends.map(({ port, security, tls }) => ({ port, security, tls }))).toEqual([
      { port: 465, security: "tls", tls: false },
    ]);
    expect(useOutcomes(engine, true)).toEqual([
      {
        success: true,
        detail: {
          context: "smtp",
          host: "127.0.0.1",
          port: 465,
          from: "ops@example.com",
          recipients: ["dev@example.com"],
          attachment_paths: [],
          attachment_total_bytes: 0,
          tls_opt_out: true,
        },
      },
    ]);
  });
});

describe("useSecret (smtp) — OAuth arm", () => {
  it("resolves the access token and passes { accessToken, username } to the injector", async () => {
    await engine.initVault("password");
    const { handle, secretId, flowMark } = await engine.createOAuthSecret("mailbox", {
      provider: "google",
      grant_type: "client_credentials",
      token_endpoint: "https://oauth.example.com/token",
      client_id: "cid",
    });
    await engine.completeOAuthFlow(secretId, SMTP_ACCESS_TOKEN, undefined, undefined, flowMark);
    const calls = installSeams(engine, {});

    await engine.useSecret(handle, SMTP_ACTION);

    expect(calls.smtp[0]?.oauth).toEqual({
      accessToken: SMTP_ACCESS_TOKEN,
      username: "ops@example.com",
    });
  });
});

describe("useSecret (smtp) — STARTTLS cannot honor the mail TLS opt-out", () => {
  const STARTTLS_ACTION: SmtpAction = { ...SMTP_ACTION, security: "starttls" };

  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
    await engine.setConnectionConfig("secret://mail", { mail: { tls: false } });
  });

  it("refuses before the injector and before the value decrypt", async () => {
    const calls = installSeams(engine, {});
    const getSecretValue = vi.spyOn(
      internalsOf<EngineInternals>(engine).secretManager,
      "getSecretValue",
    );

    try {
      await expectVaultError(
        () => engine.useSecret("secret://mail", STARTTLS_ACTION),
        ErrorCode.INVALID_INPUT,
      );

      expect(calls.smtp).toHaveLength(0);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
    } finally {
      getSecretValue.mockRestore();
    }
  });

  it("audits the refusal as a failed secret.use row WITHOUT tls_opt_out", async () => {
    installSeams(engine, {});

    await engine.useSecret("secret://mail", STARTTLS_ACTION).catch(() => undefined);

    const [row] = useOutcomes(engine, false);
    expect(row?.detail).toMatchObject({
      context: "smtp",
      host: "smtp.example.com",
      error: ErrorCode.INVALID_INPUT,
    });
    expect(row?.detail).not.toHaveProperty("tls_opt_out");
  });

  it("names the conflict and both fixes in the message", async () => {
    installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret("secret://mail", STARTTLS_ACTION),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toContain("STARTTLS");
    expect(err.message).toContain("security: tls");
  });
});

// ---------------------------------------------------------------------------
// IMAP
// ---------------------------------------------------------------------------

describe("useSecret (imap) — engine dispatch", () => {
  beforeEach(async () => {
    await initWithSecret("inbox", "ops@example.com:mailpass");
  });

  it("dispatches to the IMAP injector and returns the operation-shaped envelope", async () => {
    const calls = installSeams(engine, {
      imap: {
        result: { type: "imap", operation: "search", uids: [3, 9] },
        auditDetails: {
          host: "imap.example.com",
          mailbox: "INBOX",
          operation: "search",
          uid_count: 2,
        },
      },
    });

    const res = await engine.useSecret("secret://inbox", IMAP_ACTION);

    expect(calls.imap).toHaveLength(1);
    expect(res).toEqual({ type: "imap", operation: "search", uids: [3, 9] });
  });

  it("hands the stored injection policy to the IMAP injector", async () => {
    await engine.setInjectionPolicy("secret://inbox", { imap_read_only: true });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://inbox", IMAP_ACTION);

    expect(calls.imap).toHaveLength(1);
    expect(calls.imap[0]?.policy.imap_read_only).toBe(true);
  });

  it("returns fetched messages under the imap envelope", async () => {
    installSeams(engine, {
      imap: {
        result: {
          type: "imap",
          operation: "fetch",
          messages: [{ uid: 4, flags: ["\\Seen"], text: "hello" }],
        },
        auditDetails: {
          host: "imap.example.com",
          mailbox: "INBOX",
          operation: "fetch",
          uid_count: 1,
        },
      },
    });

    const res = await engine.useSecret("secret://inbox", {
      ...IMAP_ACTION,
      operation: { kind: "fetch", uids: [4], parts: "text" },
    });

    expect(res).toEqual({
      type: "imap",
      operation: "fetch",
      messages: [{ uid: 4, flags: ["\\Seen"], text: "hello" }],
    });
  });

  it("returns the affected count for a mutation", async () => {
    installSeams(engine, {
      imap: {
        result: { type: "imap", operation: "store", affected: 3 },
        auditDetails: {
          host: "imap.example.com",
          mailbox: "INBOX",
          operation: "store",
          uid_count: 3,
        },
      },
    });

    const res = await engine.useSecret("secret://inbox", {
      ...IMAP_ACTION,
      operation: { kind: "store", uids: [1, 2, 3], add_flags: ["\\Seen"] },
    });

    expect(res).toEqual({ type: "imap", operation: "store", affected: 3 });
  });

  it("writes a successful secret.use row carrying the imap details", async () => {
    installSeams(engine, {
      imap: {
        result: { type: "imap", operation: "search", uids: [3, 9] },
        auditDetails: {
          host: "imap.example.com",
          mailbox: "Archive",
          operation: "search",
          uid_count: 2,
        },
      },
    });

    await engine.useSecret("secret://inbox", { ...IMAP_ACTION, mailbox: "Archive" });

    expect(useOutcomes(engine, true)[0]?.detail).toEqual({
      context: "imap",
      host: "imap.example.com",
      mailbox: "Archive",
      operation: "search",
      uid_count: 2,
    });
  });

  it("writes a failed secret.use row with a zero uid_count on a denial", async () => {
    installSeams(engine, {
      imap: () => {
        throw VaultError.imapMutationNotAllowed("expunge");
      },
    });

    await expect(
      engine.useSecret("secret://inbox", { ...IMAP_ACTION, operation: { kind: "expunge" } }),
    ).rejects.toMatchObject({ code: ErrorCode.IMAP_MUTATION_NOT_ALLOWED });

    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: "expunge",
      uid_count: 0,
      error: ErrorCode.IMAP_MUTATION_NOT_ALLOWED,
    });
  });

  it("maps a non-VaultError injector throw to a redacted INTERNAL_ERROR and still audits the denial", async () => {
    installSeams(engine, {
      imap: () => {
        throw new Error("boom");
      },
    });

    const err = await expectVaultError(
      () => engine.useSecret("secret://inbox", IMAP_ACTION),
      ErrorCode.INTERNAL_ERROR,
    );

    // (b) no raw non-VaultError escapes to the caller.
    expect(err.message).not.toContain("boom");
    // (a) the denial is still audited, with the mapped code.
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 0,
      error: ErrorCode.INTERNAL_ERROR,
    });
  });

  it("an audit write that fails inside the choke point still leaves as a redacted INTERNAL_ERROR", async () => {
    installSeams(engine, {
      imap: () => {
        throw new Error("boom");
      },
    });
    const insert = vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementation(() => {
      throw new Error("audit unavailable");
    });

    let err: VaultError;
    try {
      err = await expectVaultError(
        () => engine.useSecret("secret://inbox", IMAP_ACTION),
        ErrorCode.INTERNAL_ERROR,
      );
      expect(insert).toHaveBeenCalledTimes(2);
    } finally {
      insert.mockRestore();
    }

    expect(err.message).toBe("the audit write failed unexpectedly");
    expect(err.message).not.toContain("boom");
  });

  it("threads the connection mail group's CA pin to the injector", async () => {
    await engine.setConnectionConfig("secret://inbox", { mail: { tls: { ca: "-----CA-----" } } });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://inbox", IMAP_ACTION);

    expect(calls.imap[0]?.connection).toEqual({ tls: { ca: "-----CA-----" } });
  });

  it("refuses an allowlisted private target SSRF_BLOCKED in the real injector, unconnected, and audits it", async () => {
    await engine.setInjectionPolicy("secret://inbox", { host_allowlist: ["10.0.0.1"] });
    const connects: ImapConnectOptions[] = [];
    internalsOf<{ imapInjector: ImapRunner }>(engine).imapInjector = new ImapInjector({
      connectImap: (opts) => {
        connects.push(opts);
        return Promise.reject(new Error("connectImap must not be called"));
      },
    });

    await expectVaultError(
      () => engine.useSecret("secret://inbox", { ...IMAP_ACTION, host: "10.0.0.1" }),
      ErrorCode.SSRF_BLOCKED,
    );

    expect(connects).toEqual([]);
    expect(useOutcomes(engine, false)).toEqual([
      {
        success: false,
        detail: {
          context: "imap",
          host: "10.0.0.1",
          port: 993,
          mailbox: "INBOX",
          operation: "search",
          uid_count: 0,
          error: ErrorCode.SSRF_BLOCKED,
        },
      },
    ]);
  });

  it("refuses an allowlisted IPv6 literal host INVALID_INPUT in the real injector, unconnected, with one failed row", async () => {
    await engine.setInjectionPolicy("secret://inbox", { host_allowlist: ["[::1]"] });
    const connects: ImapConnectOptions[] = [];
    internalsOf<{ imapInjector: ImapRunner }>(engine).imapInjector = new ImapInjector({
      connectImap: (opts) => {
        connects.push(opts);
        return Promise.reject(new Error("connectImap must not be called"));
      },
    });

    await expectVaultError(
      () => engine.useSecret("secret://inbox", { ...IMAP_ACTION, host: "[::1]" }),
      ErrorCode.INVALID_INPUT,
    );

    expect(connects).toEqual([]);
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "imap",
          host: "[::1]",
          mailbox: "INBOX",
          operation: "search",
          uid_count: 0,
          error: ErrorCode.INVALID_INPUT,
        },
      },
    ]);
  });

  it("an unparsed action without mailbox examines INBOX, and its row names it", async () => {
    await engine.setInjectionPolicy("secret://inbox", { host_allowlist: ["127.0.0.1"] });
    const selects: { mailbox: string; readOnly: boolean }[] = [];
    const client: ImapClientLike = {
      select: (mailbox, readOnly) => {
        selects.push({ mailbox, readOnly });
        return Promise.resolve({ exists: 0 });
      },
      searchUids: () => Promise.resolve([]),
      fetch: () => Promise.resolve([]),
      store: () => Promise.resolve(0),
      move: () => Promise.resolve(0),
      copy: () => Promise.resolve(0),
      expunge: () => Promise.resolve(0),
      logout: () => Promise.resolve(),
    };
    internalsOf<{ imapInjector: ImapRunner }>(engine).imapInjector = new ImapInjector({
      connectImap: () => Promise.resolve(client),
    });

    await engine.useSecret("secret://inbox", {
      ...IMAP_ACTION,
      host: "127.0.0.1",
      mailbox: undefined,
    } as unknown as ImapAction);

    expect(selects).toEqual([{ mailbox: "INBOX", readOnly: true }]);
    expect(useOutcomes(engine, true)).toEqual([
      {
        success: true,
        detail: {
          context: "imap",
          host: "127.0.0.1",
          port: 993,
          mailbox: "INBOX",
          operation: "search",
          uid_count: 0,
        },
      },
    ]);
  });
});

describe("useSecret (imap) — mail TLS opt-out is refused (implicit-TLS only)", () => {
  beforeEach(async () => {
    await initWithSecret("inbox", "ops@example.com:mailpass");
    await engine.setConnectionConfig("secret://inbox", { mail: { tls: false } });
  });

  it("refuses before the injector is reached", async () => {
    const calls = installSeams(engine, {});

    await expect(engine.useSecret("secret://inbox", IMAP_ACTION)).rejects.toMatchObject({
      code: ErrorCode.INVALID_INPUT,
    });

    expect(calls.imap).toHaveLength(0);
  });

  it("names the conflict and the admin fix in the message", async () => {
    installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret("secret://inbox", IMAP_ACTION),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toContain("implicit-TLS");
    expect(err.message).toContain("two secrets");
  });

  it("audits the refusal as a failed secret.use row", async () => {
    installSeams(engine, {});

    await engine.useSecret("secret://inbox", IMAP_ACTION).catch(() => undefined);

    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 0,
      error: ErrorCode.INVALID_INPUT,
    });
  });

  it("still honors the same opt-out for the smtp leg (plaintext is an SMTP-only opt-out)", async () => {
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://inbox", SMTP_ACTION);

    expect(calls.smtp[0]?.connection).toEqual({ tls: false });
  });
});

describe("useSecret (imap) — an OAuth-type secret is refused (no XOAUTH2 account name)", () => {
  let oauthHandle: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const { handle, secretId, flowMark } = await engine.createOAuthSecret("mailbox", {
      provider: "google",
      grant_type: "client_credentials",
      token_endpoint: "https://oauth.example.com/token",
      client_id: "cid",
    });
    oauthHandle = handle;
    await engine.completeOAuthFlow(secretId, IMAP_ACCESS_TOKEN, undefined, undefined, flowMark);
  });

  it("refuses before the injector, so the access token never reaches the wire", async () => {
    const calls = installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret(oauthHandle, IMAP_ACTION),
      ErrorCode.INVALID_INPUT,
    );

    expect(calls.imap).toHaveLength(0);
    expectAbsent(err.message, ACCESS_TOKEN_PREFIX);
    expect(err.message).toContain("XOAUTH2");
  });

  it("audits the refusal as a failed secret.use row", async () => {
    installSeams(engine, {});

    await engine.useSecret(oauthHandle, IMAP_ACTION).catch(() => undefined);

    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 0,
      error: ErrorCode.INVALID_INPUT,
    });
  });
});

describe("useSecret (imap) — OAuth arm (XOAUTH2 via the action's account field)", () => {
  let oauthHandle: string;

  beforeEach(async () => {
    await engine.initVault("password");
    const { handle, secretId, flowMark } = await engine.createOAuthSecret("mailbox", {
      provider: "google",
      grant_type: "client_credentials",
      token_endpoint: "https://oauth.example.com/token",
      client_id: "cid",
    });
    oauthHandle = handle;
    await engine.completeOAuthFlow(secretId, IMAP_ACCESS_TOKEN, undefined, undefined, flowMark);
  });

  it("resolves the access token and passes { accessToken, username } to the injector", async () => {
    const calls = installSeams(engine, {});

    const res = await engine.useSecret(oauthHandle, {
      ...IMAP_ACTION,
      account: "agent@example.com",
    });

    expect(calls.imap).toHaveLength(1);
    expect(calls.imap[0]?.oauth).toEqual({
      accessToken: IMAP_ACCESS_TOKEN,
      username: "agent@example.com",
    });
    expect(res).toEqual({ type: "imap", operation: "search", uids: [7] });
  });

  it("still refuses without the account field, naming it in the message", async () => {
    const calls = installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret(oauthHandle, IMAP_ACTION),
      ErrorCode.INVALID_INPUT,
    );

    expect(calls.imap).toHaveLength(0);
    expect(err.message).toContain("'account'");
  });
});

describe("useSecret (imap) — the account field is refused for the username:password arm", () => {
  beforeEach(async () => {
    await initWithSecret("inbox", "ops@example.com:mailpass");
  });

  it("refuses before the injector is reached", async () => {
    const calls = installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret("secret://inbox", { ...IMAP_ACTION, account: "agent@example.com" }),
      ErrorCode.INVALID_INPUT,
    );

    expect(calls.imap).toHaveLength(0);
    expect(err.message).toContain("'account'");
  });

  it("audits the refusal as a failed secret.use row naming the attempted identity", async () => {
    installSeams(engine, {});

    await engine
      .useSecret("secret://inbox", { ...IMAP_ACTION, account: "agent@example.com" })
      .catch(() => undefined);

    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "imap",
      host: "imap.example.com",
      port: 993,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 0,
      auth_account: "agent@example.com",
      error: ErrorCode.INVALID_INPUT,
    });
  });
});

describe("useSecret (imap) — both refusals run before the credential is produced", () => {
  it("the OAuth×imap refusal happens before any token fetch or refresh", async () => {
    vi.mocked(pinnedPost).mockClear();
    // A stub that would succeed: if the refusal is late, the refresh runs to
    // completion — POST, persisted rotation and the `oauth.refresh` row.
    const postSpy = vi.mocked(pinnedPost).mockResolvedValue({
      status: 200,
      text: JSON.stringify({
        access_token: ROTATED_ACCESS_TOKEN,
        refresh_token: ROTATED_REFRESH_TOKEN,
        expires_in: 3600,
      }),
    });
    try {
      await engine.initVault("password");
      const { handle, secretId, flowMark } = await engine.createOAuthSecret("mailbox", {
        provider: "google",
        grant_type: "client_credentials",
        // Loopback, so the SSRF pre-flight skips DNS, and a client secret,
        // without which a client-credentials refresh stops before its POST: a
        // refresh that is allowed to start really does reach the stubbed pinnedPost.
        token_endpoint: "http://127.0.0.1:1/token",
        client_id: "cid",
        client_secret: "cid-secret",
      });
      // Arm the auto-refresh: an access token expiring inside the 60 s window
      // with a refresh_token beside it is exactly the shape
      // `getOAuthAccessToken` POSTs to the token endpoint for.
      await engine.completeOAuthFlow(
        secretId,
        IMAP_ACCESS_TOKEN,
        "rt-1",
        Date.now() + 30_000,
        flowMark,
      );
      const calls = installSeams(engine, {});

      await expect(engine.useSecret(handle, IMAP_ACTION)).rejects.toMatchObject({
        code: ErrorCode.INVALID_INPUT,
      });

      expect(calls.imap).toHaveLength(0);
      expect(postSpy).toHaveBeenCalledTimes(0);
      expect(engine.queryAudit({ eventType: AuditEventType.OAUTH_REFRESH })).toHaveLength(0);
    } finally {
      vi.mocked(pinnedPost).mockReset();
    }
  });

  it("the tls:false×imap refusal happens before the value decrypt", async () => {
    await initWithSecret("inbox", "ops@example.com:mailpass");
    await engine.setConnectionConfig("secret://inbox", { mail: { tls: false } });
    const calls = installSeams(engine, {});
    const getSecretValue = vi.spyOn(
      internalsOf<EngineInternals>(engine).secretManager,
      "getSecretValue",
    );

    try {
      await expect(engine.useSecret("secret://inbox", IMAP_ACTION)).rejects.toMatchObject({
        code: ErrorCode.INVALID_INPUT,
      });

      expect(calls.imap).toHaveLength(0);
      expect(getSecretValue).toHaveBeenCalledTimes(0);
    } finally {
      getSecretValue.mockRestore();
    }
  });
});

// ---------------------------------------------------------------------------
// SMTP and IMAP: what the client's TLS connection negotiated, on the use's row
// ---------------------------------------------------------------------------

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const certificate = (name: string): string => readFileSync(join(CERTS, name), "utf8");
// It names 127.0.0.1, so the engine reaches the fakes through the SSRF floor with the identity proven.
const LOOPBACK_PAIR = {
  cert: certificate("second-ca-cert.pem"),
  key: certificate("second-ca-key.pem"),
};
const HYBRID_FACTS = { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" };

interface MailServer {
  port: number;
  agreed(): number;
  close(): Promise<void>;
}

/** What a mail server does with the login that the row needs. */
interface AtLogin {
  auth?: "ok" | "fail";
  atLogin?: () => void;
}

interface MailLeg {
  leg: string;
  code: ErrorCode;
  start(tls: SecureContextOptions, script: AtLogin): Promise<MailServer>;
  action(port: number): SmtpAction | ImapAction;
  /** The row's detail beside `host`, `port` and what the row's own case adds. */
  detail: Record<string, unknown>;
}

const smtpLeg = (security: SmtpAction["security"]): MailLeg => ({
  leg: `smtp ${security}`,
  code: ErrorCode.SMTP_DELIVERY_FAILED,
  start: (tls, script) =>
    startFakeSmtp(
      {
        starttls: security === "starttls",
        implicitTls: security === "tls",
        authMechanisms: ["PLAIN"],
        ...script,
      },
      tls,
    ),
  action: (port) => ({ ...SMTP_ACTION, host: "127.0.0.1", port, security }),
  detail: {
    context: "smtp",
    from: SMTP_ACTION.from,
    recipients: SMTP_ACTION.to,
    attachment_paths: [],
    attachment_total_bytes: 0,
  },
});

const MAIL_LEGS: MailLeg[] = [
  smtpLeg("tls"),
  smtpLeg("starttls"),
  {
    leg: "imap",
    code: ErrorCode.IMAP_OPERATION_FAILED,
    start: (tls, script) => startFakeImap(script, tls),
    action: (port) => ({ ...IMAP_ACTION, host: "127.0.0.1", port }),
    detail: { context: "imap", mailbox: "INBOX", operation: "search", uid_count: 0 },
  },
];

describe.each(MAIL_LEGS)(
  "useSecret ($leg) — the row names what the TLS connection negotiated",
  ({ code, start, action, detail }) => {
    const closers: (() => Promise<void>)[] = [];

    beforeEach(async () => {
      await initWithSecret("mail", "ops@example.com:mailpass");
      vi.mocked(tlsConnect).mockClear();
    });

    afterEach(async () => {
      for (const close of closers.splice(0)) await close();
    });

    async function peerAt(peer: PqPeer, script: AtLogin = {}): Promise<MailServer> {
      const server = await start({ ...LOOPBACK_PAIR, ...pqPeerOptions(peer) }, script);
      closers.push(server.close);
      return server;
    }

    async function use(
      port: number,
      pqKeyExchange: boolean,
      ca = LOOPBACK_PAIR.cert,
    ): Promise<unknown> {
      await engine.setInjectionPolicy("secret://mail", {
        host_allowlist: [`127.0.0.1:${port}`],
        pq_key_exchange: pqKeyExchange,
      });
      await engine.setConnectionConfig("secret://mail", { mail: { tls: { ca } } });
      return engine.useSecret("secret://mail", action(port));
    }

    const expectOneRow = (success: boolean, port: number, fields: object): void => {
      expect(useOutcomes(engine)).toStrictEqual([
        { success, detail: { ...detail, host: "127.0.0.1", port, ...fields } },
      ]);
    };

    it.each(["classical-tls13", "tls12"] as const)(
      "%s: a use refused under the field leaves one failed row with the flag and no facts",
      async (peer) => {
        const server = await peerAt(peer);

        const refusal = await expectVaultError(
          () => use(server.port, true),
          ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        );

        expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("refused").message);
        expect(server.agreed()).toBe(0);
        expectOneRow(false, server.port, {
          error: "PQ_KEY_EXCHANGE_REQUIRED",
          pq_key_exchange: true,
        });
      },
    );

    it("a use served under the field has the flag and the facts", async () => {
      const { port } = await peerAt("hybrid-only");
      await use(port, true);
      expectOneRow(true, port, { ...HYBRID_FACTS, pq_key_exchange: true });
    });

    it.each([
      ["tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
      ["classical-tls13", { tls_version: "TLSv1.3", tls_group: "X25519" }],
      ["hybrid-only", HYBRID_FACTS],
    ] as const)("without the field the row has the facts alone: %s", async (peer, facts) => {
      const { port } = await peerAt(peer);
      await use(port, false);
      expectOneRow(true, port, facts);
    });

    it(`a failed login keeps ${code}, its row the flag and the facts`, async () => {
      const { port } = await peerAt("hybrid-only", { auth: "fail" });
      await expectVaultError(() => use(port, true), code);
      expectOneRow(false, port, { error: code, ...HYBRID_FACTS, pq_key_exchange: true });
    });

    it(`a certificate the CA does not sign keeps ${code}, its row the flag alone`, async () => {
      const server = await peerAt("hybrid-only");

      await expectVaultError(() => use(server.port, true, certificate("rsa-cert.pem")), code);

      expect(server.agreed()).toBe(1);
      expectOneRow(false, server.port, { error: code, pq_key_exchange: true });
    });

    async function resettingPort(): Promise<number> {
      const server = createServer((socket) => void socket.resetAndDestroy());
      closers.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      return (server.address() as AddressInfo).port;
    }

    it.each([
      ["a dead port", deadPort],
      ["a server that resets the connection", resettingPort],
    ])(`%s keeps ${code}, its row the flag alone`, async (_what, portOf) => {
      const port = await portOf();
      await expectVaultError(() => use(port, true), code);
      expectOneRow(false, port, { error: code, pq_key_exchange: true });
    });

    // node's TLS server has no way to send an alert of its choice, so the client's socket is given its error.
    it(`an alert 40 behind the agreed handshake keeps ${code}, its row the flag and the facts`, async () => {
      const alert = Object.assign(
        new Error("SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure"),
        { code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE" },
      );
      const atLogin = vi.fn(() => {
        const [dialled] = vi.mocked(tlsConnect).mock.results;
        (dialled?.value as Socket).destroy(alert);
      });
      const { port } = await peerAt("hybrid-only", { atLogin });

      await expectVaultError(() => use(port, true), code);

      expect(atLogin).toHaveBeenCalledTimes(1);
      expect(vi.mocked(tlsConnect)).toHaveBeenCalledTimes(1);
      expectOneRow(false, port, { error: code, ...HYBRID_FACTS, pq_key_exchange: true });
    });
  },
);

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

const WS_TOKEN = "ws-token-value";

describe("useSecret (websocket) — engine dispatch", () => {
  beforeEach(async () => {
    await initWithSecret("ws", WS_TOKEN);
  });

  it("dispatches to the WebSocket injector and returns the websocket envelope", async () => {
    const calls = installSeams(engine, {
      websocket: { type: "websocket", messages: ["a", "b"], close_code: 1000 },
    });

    const res = await engine.useSecret("secret://ws", WS_ACTION);

    expect(calls.websocket).toHaveLength(1);
    expect(calls.websocket[0]?.secretValue).toBe(WS_TOKEN);
    expect(res).toEqual({ type: "websocket", messages: ["a", "b"], close_code: 1000 });
  });

  it("hands the stored injection policy to the WebSocket executor", async () => {
    await engine.setInjectionPolicy("secret://ws", {
      url_allowlist: ["wss://stream.example.com/*"],
    });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://ws", WS_ACTION);

    expect(calls.websocket).toHaveLength(1);
    expect(calls.websocket[0]?.policy.url_allowlist).toEqual(["wss://stream.example.com/*"]);
  });

  it("writes a successful secret.use row carrying the websocket details", async () => {
    installSeams(engine, {
      websocket: { type: "websocket", messages: ["a", "b"], close_code: 1000 },
    });

    await engine.useSecret("secret://ws", WS_ACTION);

    expect(useOutcomes(engine, true)[0]?.detail).toEqual({
      context: "websocket",
      url: "wss://stream.example.com/feed",
      sent: 1,
      received: 2,
    });
  });

  it("writes a failed secret.use row with received 0 on a connect failure", async () => {
    installSeams(engine, {
      websocket: () => {
        throw VaultError.websocketConnectFailed("wss://stream.example.com");
      },
    });

    await expect(engine.useSecret("secret://ws", WS_ACTION)).rejects.toMatchObject({
      code: ErrorCode.WEBSOCKET_CONNECT_FAILED,
    });

    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "websocket",
      url: "wss://stream.example.com/feed",
      sent: 1,
      received: 0,
      error: ErrorCode.WEBSOCKET_CONNECT_FAILED,
    });
  });

  it("maps a non-VaultError executor throw to a redacted INTERNAL_ERROR and still audits the denial", async () => {
    installSeams(engine, {
      websocket: () => {
        throw new Error("boom");
      },
    });

    const err = await expectVaultError(
      () => engine.useSecret("secret://ws", WS_ACTION),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).not.toContain("boom");
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "websocket",
      url: "wss://stream.example.com/feed",
      sent: 1,
      received: 0,
      error: ErrorCode.INTERNAL_ERROR,
    });
  });
});

const WS_LIVE_CREDENTIAL = "ws-live-credential";

// response_mode and timeout_ms through the
// engine and the real executor against loopback servers — no seam installed.
describe("useSecret (websocket) — response_mode and timeout_ms on a loopback server", () => {
  beforeEach(async () => {
    await initWithSecret("ws-live", WS_LIVE_CREDENTIAL);
  });

  it("status_only returns no frame, only the close code, and the row counts none received", async () => {
    const fake = await startFakeWsServer({ messages: [`echo: ${WS_LIVE_CREDENTIAL}`] });
    try {
      const url = `ws://127.0.0.1:${fake.port}/feed`;
      await engine.setInjectionPolicy("secret://ws-live", {
        url_allowlist: [`ws://127.0.0.1:${fake.port}/*`],
        response_mode: "status_only",
      });

      const res = await engine.useSecret("secret://ws-live", {
        type: "websocket",
        url,
        injection: { type: "bearer" },
        message: "ping",
      });

      if (res.type !== "websocket") throw new Error("expected websocket result");
      expect(res.messages).toEqual([]);
      expect(res.close_code).not.toBeNull();
      expect(fake.requests()).toHaveLength(1);
      expect(fake.requests()[0]?.headers.authorization).toBe(`Bearer ${WS_LIVE_CREDENTIAL}`);
      expect(useOutcomes(engine, true)[0]?.detail).toEqual({
        context: "websocket",
        url,
        sent: 1,
        received: 0,
      });
    } finally {
      await fake.close();
    }
  });

  it("a timeout_ms shorter than the handshake reply refuses WEBSOCKET_CONNECT_FAILED and closes the socket", async () => {
    const arrived: Socket[] = [];
    let request = "";
    let closed = 0;
    const silent = createServer((socket) => {
      arrived.push(socket);
      socket.on("data", (chunk: Buffer) => {
        request += chunk.toString("latin1");
      });
      socket.on("error", () => undefined);
      socket.on("close", () => {
        closed += 1;
      });
    });
    await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", resolve));
    const port = (silent.address() as AddressInfo).port;
    try {
      const url = `ws://127.0.0.1:${port}/feed`;
      await engine.setInjectionPolicy("secret://ws-live", {
        url_allowlist: [`ws://127.0.0.1:${port}/*`],
      });

      await expectVaultError(
        () =>
          engine.useSecret("secret://ws-live", {
            type: "websocket",
            url,
            injection: { type: "bearer" },
            message: "ping",
            timeout_ms: 300,
          }),
        ErrorCode.WEBSOCKET_CONNECT_FAILED,
      );

      expect(arrived).toHaveLength(1);
      expect(request).toContain("GET /feed HTTP/1.1");
      await vi.waitFor(() => expect(closed).toBe(1));
      expect(useOutcomes(engine, false)[0]?.detail).toEqual({
        context: "websocket",
        url,
        sent: 1,
        received: 0,
        error: ErrorCode.WEBSOCKET_CONNECT_FAILED,
      });
    } finally {
      for (const socket of arrived) socket.destroy();
      await new Promise<void>((resolve) => silent.close(() => resolve()));
    }
  }, 10_000);
});

// ---------------------------------------------------------------------------
// SFTP
// ---------------------------------------------------------------------------

describe("useSecret (sftp) — engine dispatch", () => {
  beforeEach(async () => {
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
  });

  it("dispatches to the sftp executor and returns the process-shaped envelope", async () => {
    const calls = installSeams(engine, {
      sftp: { type: "sftp", exit_code: 0, stdout: "file1\nfile2\n", stderr: "" },
    });

    const res = await engine.useSecret("secret://deploy", SFTP_ACTION);

    expect(calls.sftp).toHaveLength(1);
    expect(calls.sftp[0]?.secretValue).toBe("FAKE-PRIVATE-KEY-PEM");
    expect(res).toEqual({ type: "sftp", exit_code: 0, stdout: "file1\nfile2\n", stderr: "" });
  });

  it("writes a successful secret.use row carrying the sftp details", async () => {
    installSeams(engine, { sftp: { type: "sftp", exit_code: 0, stdout: "", stderr: "" } });

    await engine.useSecret("secret://deploy", {
      ...SFTP_ACTION,
      operation: "upload",
      remote_path: "/srv/report.pdf",
      local_path: "/tmp/report.pdf",
    });

    expect(useOutcomes(engine, true)).toHaveLength(1);
    expect(useOutcomes(engine, true)[0]?.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "upload",
      port: null,
      remote_path: "/srv/report.pdf",
      local_path: "/tmp/report.pdf",
      network_isolation: false,
      fs_isolation: false,
    });
  });

  it("writes a failed secret.use row naming the attempted host/operation/paths on a denial", async () => {
    installSeams(engine, {
      sftp: () => {
        throw VaultError.hostNotAllowed("deploy.example.com");
      },
    });

    await expect(engine.useSecret("secret://deploy", SFTP_ACTION)).rejects.toMatchObject({
      code: ErrorCode.HOST_NOT_ALLOWED,
    });

    const rows = useOutcomes(engine, false);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "list",
      port: null,
      remote_path: "/srv/reports",
      local_path: null,
      network_isolation: false,
      fs_isolation: false,
      error: ErrorCode.HOST_NOT_ALLOWED,
    });
  });

  it("writes a failed secret.use row for a graceful (non-throwing) timeout result", async () => {
    installSeams(engine, {
      sftp: {
        type: "sftp",
        exit_code: null,
        stdout: "",
        stderr: "",
        timed_out: true,
        error: ErrorCode.PROCESS_TIMEOUT,
      },
    });

    const res = await engine.useSecret("secret://deploy", SFTP_ACTION);

    expect(res).toMatchObject({ error: ErrorCode.PROCESS_TIMEOUT });
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "list",
      port: null,
      remote_path: "/srv/reports",
      local_path: null,
      network_isolation: false,
      fs_isolation: false,
      error: ErrorCode.PROCESS_TIMEOUT,
    });
  });

  it("carries the descendant sweep's outcome onto the graceful-timeout row", async () => {
    installSeams(engine, {
      sftp: {
        type: "sftp",
        exit_code: null,
        stdout: "",
        stderr: "",
        timed_out: true,
        error: ErrorCode.PROCESS_TIMEOUT,
      },
      sftpDescendantSweep: { killed: 0, failed: true },
    });

    const res = await engine.useSecret("secret://deploy", SFTP_ACTION);

    expect(res).toMatchObject({ error: ErrorCode.PROCESS_TIMEOUT });
    expect(res).not.toHaveProperty("descendant_sweep");
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "list",
      port: null,
      remote_path: "/srv/reports",
      local_path: null,
      network_isolation: false,
      fs_isolation: false,
      error: ErrorCode.PROCESS_TIMEOUT,
      descendant_sweep: { killed: 0, failed: true },
    });
  });

  it("carries the spawn tier and the strict flag onto the row", async () => {
    installSeams(engine, { sftpTreeKill: "job", sftpStrictTreeExit: true });
    await engine.useSecret("secret://deploy", SFTP_ACTION);
    const rows = useOutcomes(engine, true);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toMatchObject({ tree_kill: "job", strict_tree_exit: true });
  });

  it("writes neither key when the seam reports neither", async () => {
    installSeams(engine, {});
    await engine.useSecret("secret://deploy", SFTP_ACTION);
    const rows = useOutcomes(engine, true);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).not.toHaveProperty("tree_kill");
    expect(rows[0]?.detail).not.toHaveProperty("strict_tree_exit");
  });

  it("maps a non-VaultError executor throw to a redacted INTERNAL_ERROR and still audits the denial", async () => {
    installSeams(engine, {
      sftp: () => {
        throw new Error("boom");
      },
    });

    const err = await expectVaultError(
      () => engine.useSecret("secret://deploy", SFTP_ACTION),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).not.toContain("boom");
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "list",
      port: null,
      remote_path: "/srv/reports",
      local_path: null,
      network_isolation: false,
      fs_isolation: false,
      error: ErrorCode.INTERNAL_ERROR,
    });
  });

  it("threads the connection ssh known_hosts group to the executor (reused unchanged)", async () => {
    await engine.setConnectionConfig("secret://deploy", {
      ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAA"] },
    });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://deploy", SFTP_ACTION);

    expect(calls.sftp[0]?.connection).toEqual({
      ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAA"] },
    });
  });

  // Isolation flags pass through to the injector's spawnCaptured
  // options exactly like ssh — there is no engine-level refusal for sftp
  // (that refusal is docker-only, see below). The fake executor never
  // reaches a real spawn, so this pins only the engine's own dispatch path.
  it("passes isolation-enabled policies through without an engine-level refusal", async () => {
    await engine.setInjectionPolicy("secret://deploy", {
      network_isolation: true,
      fs_isolation: true,
    });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://deploy", SFTP_ACTION);

    expect(calls.sftp).toHaveLength(1);
    expect(calls.sftp[0]?.policy.network_isolation).toBe(true);
    expect(calls.sftp[0]?.policy.fs_isolation).toBe(true);
  });

  it("the row carries the isolation posture — the policy's flags, and the tiers the spawn reported", async () => {
    await engine.setInjectionPolicy("secret://deploy", {
      network_isolation: true,
      fs_isolation: true,
    });
    installSeams(engine, { sftpIsolationMechanism: "unshare", sftpFsIsolationMechanism: "bwrap" });

    await engine.useSecret("secret://deploy", SFTP_ACTION);

    const rows = useOutcomes(engine, true);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toMatchObject({
      context: "sftp",
      network_isolation: true,
      isolation_mechanism: "unshare",
      fs_isolation: true,
      fs_isolation_mechanism: "bwrap",
    });
  });

  it("a refusal row carries the policy's flags and no tier — the catch arm never saw a spawn result", async () => {
    await engine.setInjectionPolicy("secret://deploy", {
      network_isolation: true,
      fs_isolation: true,
    });
    installSeams(engine, {
      sftp: () => {
        throw VaultError.sshHostKeyMismatch("deploy.example.com");
      },
    });

    await expectVaultError(
      () => engine.useSecret("secret://deploy", SFTP_ACTION),
      ErrorCode.SSH_HOST_KEY_MISMATCH,
    );

    const rows = useOutcomes(engine, false);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toMatchObject({
      context: "sftp",
      network_isolation: true,
      fs_isolation: true,
      error: ErrorCode.SSH_HOST_KEY_MISMATCH,
    });
    expect(rows[0]?.detail).not.toHaveProperty("isolation_mechanism");
    expect(rows[0]?.detail).not.toHaveProperty("fs_isolation_mechanism");
  });
});

describe("useSecret (sftp) — an unparsed user outside the schema's charset is refused in core", () => {
  const CRAFTED_USER = "evil.example:sub";

  beforeEach(async () => {
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
    await engine.setInjectionPolicy("secret://deploy", {
      host_allowlist: ["deploy.example.com"],
    });
    await engine.setConnectionConfig("secret://deploy", {
      ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAA"] },
    });
  });

  it("the real executor refuses INVALID_SSH_CONFIG and the failed row carries it", async () => {
    const err = await expectVaultError(
      () => engine.useSecret("secret://deploy", { ...SFTP_ACTION, user: CRAFTED_USER }),
      ErrorCode.INVALID_SSH_CONFIG,
    );
    expect(err.message.includes(CRAFTED_USER)).toBe(false);
    const rows = useOutcomes(engine, false);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "list",
      port: null,
      remote_path: "/srv/reports",
      local_path: null,
      network_isolation: false,
      fs_isolation: false,
      error: ErrorCode.INVALID_SSH_CONFIG,
    });
  });

  it("the row keeps the leading-dash refusal's shape, field by field", async () => {
    const dashErr = await expectVaultError(
      () => engine.useSecret("secret://deploy", { ...SFTP_ACTION, user: "-l" }),
      ErrorCode.INVALID_SSH_CONFIG,
    );
    expect(dashErr.message === "host and user must not start with '-'").toBe(true);
    const dashRows = engine.queryAudit({ eventType: AuditEventType.SECRET_USE });
    expect(dashRows).toHaveLength(1);
    const dashRow = dashRows[0] as unknown as Record<string, unknown>;

    const craftedErr = await expectVaultError(
      () => engine.useSecret("secret://deploy", { ...SFTP_ACTION, user: CRAFTED_USER }),
      ErrorCode.INVALID_SSH_CONFIG,
    );
    expect(
      craftedErr.message === "host and user must be names of letters, digits, '.', '_' and '-'",
    ).toBe(true);
    const useRowsAfter = engine.queryAudit({ eventType: AuditEventType.SECRET_USE });
    expect(useRowsAfter).toHaveLength(2);
    const craftedRow = useRowsAfter.find((row) => row.id !== dashRow.id) as unknown as Record<
      string,
      unknown
    >;

    expect(Object.keys(craftedRow)).toEqual(Object.keys(dashRow));
    for (const field of Object.keys(dashRow)) {
      if (field === "id" || field === "timestamp") continue;
      expect(craftedRow[field], field).toEqual(dashRow[field]);
    }
    expect(dashRow.success).toBe(false);
    expect(dashRow.detail).toEqual({
      context: "sftp",
      host: "deploy.example.com",
      operation: "list",
      port: null,
      remote_path: "/srv/reports",
      local_path: null,
      network_isolation: false,
      fs_isolation: false,
      error: ErrorCode.INVALID_SSH_CONFIG,
    });
  });
});

const CHARSET_MESSAGE = "host and user must be names of letters, digits, '.', '_' and '-'";

const NON_STRINGS: ReadonlyArray<readonly [string, unknown]> = [
  ["a number", 5],
  ["undefined", undefined],
  ["null", null],
  ["an array", ["-x"]],
  ["an object", {}],
];

const NON_STRING_FIELDS = (["host", "user"] as const).flatMap((field) =>
  NON_STRINGS.map(([label, value]) => [field, label, value] as const),
);

const SSH_ACTION: UseSecretAction = {
  type: "ssh",
  host: "deploy.example.com",
  user: "deploy",
  command: "whoami",
};

describe("useSecret (ssh) — a non-string host or user of an unparsed caller is refused in core", () => {
  beforeEach(async () => {
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
  });

  it.each(NON_STRING_FIELDS)(
    "a %s that is %s: INVALID_SSH_CONFIG, not INTERNAL_ERROR, one failed row without the field",
    async (field, _label, value) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://deploy", {
            ...SSH_ACTION,
            [field]: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_SSH_CONFIG,
      );
      expect(err.message === CHARSET_MESSAGE).toBe(true);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      const kept = field === "host" ? { user: "deploy" } : { host: "deploy.example.com" };
      expect(rows[0]?.detail).toStrictEqual({
        context: "ssh",
        ...kept,
        error: ErrorCode.INVALID_SSH_CONFIG,
      });
    },
  );
});

describe("useSecret (sftp) — a non-string host or user of an unparsed caller is refused in core", () => {
  beforeEach(async () => {
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
  });

  it.each(NON_STRING_FIELDS)(
    "a %s that is %s: INVALID_SSH_CONFIG, not INTERNAL_ERROR, one failed row without the field",
    async (field, _label, value) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://deploy", {
            ...SFTP_ACTION,
            [field]: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_SSH_CONFIG,
      );
      expect(err.message === CHARSET_MESSAGE).toBe(true);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      const kept = field === "host" ? {} : { host: "deploy.example.com" };
      expect(rows[0]?.detail).toStrictEqual({
        context: "sftp",
        ...kept,
        operation: "list",
        port: null,
        remote_path: "/srv/reports",
        local_path: null,
        network_isolation: false,
        fs_isolation: false,
        error: ErrorCode.INVALID_SSH_CONFIG,
      });
    },
  );
});

describe("useSecret (ssh, sftp) — a port of an unparsed caller that is no integer from 1 to 65535 is refused in core", () => {
  const REFUSED_PORTS: ReadonlyArray<readonly [string, unknown]> = [
    ['the string "22"', "22"],
    ["0", 0],
    ["65536", 65_536],
    ["22.5", 22.5],
    ["an object", { port: 22 }],
  ];
  const CASES = (["ssh", "sftp"] as const).flatMap((context) =>
    REFUSED_PORTS.map(([label, port]) => [context, label, port] as const),
  );

  beforeEach(async () => {
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
    await engine.setInjectionPolicy("secret://deploy", { host_allowlist: ["deploy.example.com"] });
    await engine.setConnectionConfig("secret://deploy", {
      ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAA"] },
    });
  });

  it.each(CASES)(
    "%s, a port that is %s: INVALID_SSH_CONFIG in the port's words, one failed row that holds no port",
    async (context, _label, port) => {
      const action = context === "ssh" ? SSH_ACTION : SFTP_ACTION;
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://deploy", { ...action, port } as unknown as UseSecretAction),
        ErrorCode.INVALID_SSH_CONFIG,
      );
      expect(err.message).toBe("port must be an integer from 1 to 65535");
      expect(useOutcomes(engine)).toStrictEqual([
        {
          detail:
            context === "ssh"
              ? {
                  context,
                  host: "deploy.example.com",
                  user: "deploy",
                  error: ErrorCode.INVALID_SSH_CONFIG,
                }
              : {
                  context,
                  host: "deploy.example.com",
                  operation: "list",
                  port: null,
                  remote_path: "/srv/reports",
                  local_path: null,
                  network_isolation: false,
                  fs_isolation: false,
                  error: ErrorCode.INVALID_SSH_CONFIG,
                },
          success: false,
        },
      ]);
    },
  );
});

const PATH_DASH_MESSAGE = "sftp path must not start with '-' (would be parsed as an sftp option)";
const LOCAL_PATH_REQUIRED = "local_path is required for upload";
const LOCAL_PATH_MUST_BE_ABSOLUTE = "sftp local path must be absolute";

const NON_STRING_LOCAL_PATHS: ReadonlyArray<readonly [string, unknown, string]> = [
  ["a number", 5, LOCAL_PATH_MUST_BE_ABSOLUTE],
  ["undefined", undefined, LOCAL_PATH_REQUIRED],
  ["null", null, LOCAL_PATH_REQUIRED],
  ["an array", ["-x"], LOCAL_PATH_MUST_BE_ABSOLUTE],
  ["an object", {}, LOCAL_PATH_MUST_BE_ABSOLUTE],
];

describe("useSecret (sftp) — a non-string remote_path or local_path of an unparsed caller is refused like a malformed path", () => {
  let binDir: string;
  let savedPath: string | undefined;

  beforeEach(async () => {
    binDir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-v13-sftp-bin-")));
    const sftpPath = join(binDir, process.platform === "win32" ? "sftp.exe" : "sftp");
    writeFileSync(sftpPath, "", { mode: 0o755 });
    savedPath = process.env.PATH;
    process.env.PATH = binDir + delimiter + (savedPath ?? "");
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
    await engine.setInjectionPolicy("secret://deploy", {
      host_allowlist: ["deploy.example.com"],
      command_allowlist: [sftpPath],
    });
    await engine.setConnectionConfig("secret://deploy", {
      ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAA"] },
    });
  });

  afterEach(() => {
    if (savedPath === undefined) delete process.env.PATH;
    else process.env.PATH = savedPath;
    rmSync(binDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it.each(NON_STRINGS)(
    "a remote_path that is %s: INVALID_INPUT with the leading-dash path message, one failed row without remote_path",
    async (_label, value) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://deploy", {
            ...SFTP_ACTION,
            remote_path: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message === PATH_DASH_MESSAGE).toBe(true);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "sftp",
        host: "deploy.example.com",
        operation: "list",
        port: null,
        local_path: null,
        network_isolation: false,
        fs_isolation: false,
        error: ErrorCode.INVALID_INPUT,
      });
    },
  );

  it.each(NON_STRING_LOCAL_PATHS)(
    "an upload's local_path that is %s: INVALID_INPUT with the message the malformed path meets today, one failed row with local_path null",
    async (_label, value, message) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://deploy", {
            ...SFTP_ACTION,
            operation: "upload",
            remote_path: "/srv/report.pdf",
            local_path: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message === message).toBe(true);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "sftp",
        host: "deploy.example.com",
        operation: "upload",
        port: null,
        remote_path: "/srv/report.pdf",
        local_path: null,
        network_isolation: false,
        fs_isolation: false,
        error: ErrorCode.INVALID_INPUT,
      });
    },
  );
});

// ---------------------------------------------------------------------------
// Docker × isolation — engine-level refusal, before any dispatch arm
// ---------------------------------------------------------------------------

const DOCKER_ACTION: UseSecretAction = {
  type: "docker_registry",
  operation: "pull",
  image: "registry.example.com/app:1.0",
  timeout_ms: 300_000,
};

describe("docker_registry × isolation — refused before the dispatch arm", () => {
  beforeEach(async () => {
    await initWithSecret("reg", "robot:regpass");
  });

  it("refuses under network_isolation with NETWORK_ISOLATION_UNAVAILABLE", async () => {
    await engine.setInjectionPolicy("secret://reg", { network_isolation: true });

    const err = await expectVaultError(
      () => engine.useSecret("secret://reg", DOCKER_ACTION),
      ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
    );

    expect(err.message).toContain("Docker daemon boundary");
    expect(err.message).toContain("--no-network-isolation");
  });

  it("refuses under fs_isolation with FS_ISOLATION_UNAVAILABLE", async () => {
    await engine.setInjectionPolicy("secret://reg", { fs_isolation: true });

    const err = await expectVaultError(
      () => engine.useSecret("secret://reg", DOCKER_ACTION),
      ErrorCode.FS_ISOLATION_UNAVAILABLE,
    );

    expect(err.message).toContain("Docker daemon boundary");
  });

  it("gives the network refusal precedence when both flags are set", async () => {
    await engine.setInjectionPolicy("secret://reg", {
      network_isolation: true,
      fs_isolation: true,
    });

    await expectVaultError(
      () => engine.useSecret("secret://reg", DOCKER_ACTION),
      ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
    );
  });

  it("audits the refusal as a failed secret.use row", async () => {
    await engine.setInjectionPolicy("secret://reg", { network_isolation: true });

    await engine.useSecret("secret://reg", DOCKER_ACTION).catch(() => undefined);

    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "docker_registry",
      image: "registry.example.com/app:1.0",
      operation: "pull",
      network_isolation: true,
      error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
    });
  });

  const ISOLATION_MESSAGE = VaultError.networkIsolationUnavailable(
    "network isolation cannot be enforced across the Docker daemon boundary — the daemon, " +
      "not the spawned CLI, performs registry egress; remove the requirement via: " +
      "secret allow <handle> --no-network-isolation",
  ).message;

  it("a string image's denial row and message are today's, byte for byte", async () => {
    await engine.setInjectionPolicy("secret://reg", { network_isolation: true });
    const calls = installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret("secret://reg", DOCKER_ACTION),
      ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
    );

    expect(err.message === ISOLATION_MESSAGE).toBe(true);
    const rows = useOutcomes(engine);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(JSON.stringify(rows[0]?.detail)).toBe(
      '{"context":"docker_registry","image":"registry.example.com/app:1.0","operation":"pull",' +
        '"network_isolation":true,"error":"NETWORK_ISOLATION_UNAVAILABLE"}',
    );
    expect(calls.docker).toHaveLength(0);
  });

  it.each([
    ["a number", 5],
    ["an array", ["-x"]],
  ] as const)(
    "an image that is %s: NETWORK_ISOLATION_UNAVAILABLE with today's message, one denial row without an image key, nothing dispatched",
    async (_label, value) => {
      await engine.setInjectionPolicy("secret://reg", { network_isolation: true });
      const calls = installSeams(engine, {});

      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://reg", {
            ...DOCKER_ACTION,
            image: value,
          } as unknown as UseSecretAction),
        ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
      );

      expect(err.message === ISOLATION_MESSAGE).toBe(true);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "docker_registry",
        operation: "pull",
        network_isolation: true,
        error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
      });
      expect(calls.docker).toHaveLength(0);
    },
  );

  it("leaves the request-mediated v1.3 contexts unaffected by the isolation flags", async () => {
    await engine.setInjectionPolicy("secret://reg", {
      network_isolation: true,
      fs_isolation: true,
    });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://reg", SMTP_ACTION);
    await engine.useSecret("secret://reg", IMAP_ACTION);
    await engine.useSecret("secret://reg", WS_ACTION);

    expect(calls.smtp).toHaveLength(1);
    expect(calls.imap).toHaveLength(1);
    expect(calls.websocket).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// Docker registry — engine dispatch (isolation-free path)
// ---------------------------------------------------------------------------

describe("useSecret (docker_registry) — engine dispatch", () => {
  beforeEach(async () => {
    await initWithSecret("reg", "robot:regpass");
  });

  it("dispatches to the docker executor and returns the process-shaped envelope", async () => {
    const calls = installSeams(engine, {
      docker: {
        type: "docker_registry",
        operation: "pull",
        exit_code: 0,
        stdout: "Pulled\n",
        stderr: "",
      },
    });

    const res = await engine.useSecret("secret://reg", DOCKER_ACTION);

    expect(calls.docker).toHaveLength(1);
    expect(calls.docker[0]?.secretValue).toBe("robot:regpass");
    expect(res).toEqual({
      type: "docker_registry",
      operation: "pull",
      exit_code: 0,
      stdout: "Pulled\n",
      stderr: "",
    });
  });

  it("hands the stored injection policy to the docker injector", async () => {
    await engine.setInjectionPolicy("secret://reg", { strict_tree_exit: true });
    const calls = installSeams(engine, {});

    await engine.useSecret("secret://reg", DOCKER_ACTION);

    expect(calls.docker).toHaveLength(1);
    expect(calls.docker[0]?.policy.strict_tree_exit).toBe(true);
  });

  it("writes a successful secret.use row carrying the docker details", async () => {
    installSeams(engine, {});

    await engine.useSecret("secret://reg", DOCKER_ACTION);

    expect(useOutcomes(engine, true)).toHaveLength(1);
    expect(useOutcomes(engine, true)[0]?.detail).toEqual({
      context: "docker_registry",
      registry: "registry.example.com",
      image: "registry.example.com/app:1.0",
      operation: "pull",
    });
  });

  it("writes a failed secret.use row naming the registry/image/operation on a denial", async () => {
    installSeams(engine, {
      docker: () => {
        throw VaultError.hostNotAllowed("registry.example.com");
      },
    });

    await expect(engine.useSecret("secret://reg", DOCKER_ACTION)).rejects.toMatchObject({
      code: ErrorCode.HOST_NOT_ALLOWED,
    });

    const rows = useOutcomes(engine, false);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toEqual({
      context: "docker_registry",
      registry: "registry.example.com",
      image: "registry.example.com/app:1.0",
      operation: "pull",
      error: ErrorCode.HOST_NOT_ALLOWED,
    });
  });

  it("writes a failed secret.use row for a graceful (non-throwing) timeout result", async () => {
    installSeams(engine, {
      docker: {
        type: "docker_registry",
        operation: "pull",
        exit_code: null,
        stdout: "",
        stderr: "",
        timed_out: true,
        error: ErrorCode.PROCESS_TIMEOUT,
      },
    });

    const res = await engine.useSecret("secret://reg", DOCKER_ACTION);

    expect(res).toMatchObject({ error: ErrorCode.PROCESS_TIMEOUT });
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "docker_registry",
      registry: "registry.example.com",
      image: "registry.example.com/app:1.0",
      operation: "pull",
      error: ErrorCode.PROCESS_TIMEOUT,
    });
  });

  it("carries the descendant sweep's outcome onto the graceful-timeout row", async () => {
    installSeams(engine, {
      docker: {
        type: "docker_registry",
        operation: "pull",
        exit_code: null,
        stdout: "",
        stderr: "",
        timed_out: true,
        error: ErrorCode.PROCESS_TIMEOUT,
      },
      dockerDescendantSweep: { killed: 1, failed: true },
    });

    const res = await engine.useSecret("secret://reg", DOCKER_ACTION);

    expect(res).toMatchObject({ error: ErrorCode.PROCESS_TIMEOUT });
    expect(res).not.toHaveProperty("descendant_sweep");
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "docker_registry",
      registry: "registry.example.com",
      image: "registry.example.com/app:1.0",
      operation: "pull",
      error: ErrorCode.PROCESS_TIMEOUT,
      descendant_sweep: { killed: 1, failed: true },
    });
  });

  it("carries the spawn tier and the strict flag onto the row", async () => {
    installSeams(engine, { dockerTreeKill: "job", dockerStrictTreeExit: true });
    await engine.useSecret("secret://reg", DOCKER_ACTION);
    const rows = useOutcomes(engine, true);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toMatchObject({ tree_kill: "job", strict_tree_exit: true });
  });

  it("writes neither key when the seam reports neither", async () => {
    installSeams(engine, {});
    await engine.useSecret("secret://reg", DOCKER_ACTION);
    const rows = useOutcomes(engine, true);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).not.toHaveProperty("tree_kill");
    expect(rows[0]?.detail).not.toHaveProperty("strict_tree_exit");
  });

  it("maps a non-VaultError executor throw to a redacted INTERNAL_ERROR and still audits the denial", async () => {
    installSeams(engine, {
      docker: () => {
        throw new Error("boom");
      },
    });

    const err = await expectVaultError(
      () => engine.useSecret("secret://reg", DOCKER_ACTION),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).not.toContain("boom");
    expect(useOutcomes(engine, false)[0]?.detail).toEqual({
      context: "docker_registry",
      registry: "registry.example.com",
      image: "registry.example.com/app:1.0",
      operation: "pull",
      error: ErrorCode.INTERNAL_ERROR,
    });
  });

  // The isolation guard fires BEFORE this arm: a docker × isolation secret is
  // refused and the injector fake must never be reached (pins the ordering that
  // keeps the isolation refusal in front of the docker dispatch).
  it("never reaches the injector fake when isolation is set on the secret", async () => {
    await engine.setInjectionPolicy("secret://reg", { network_isolation: true });
    const calls = installSeams(engine, {});

    await expect(engine.useSecret("secret://reg", DOCKER_ACTION)).rejects.toMatchObject({
      code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
    });

    expect(calls.docker).toHaveLength(0);
  });
});

describe("useSecret (docker_registry) — a non-string image of an unparsed caller is refused like a dash-led reference", () => {
  beforeEach(async () => {
    await initWithSecret("reg", "robot:regpass");
  });

  it.each(NON_STRINGS)(
    "an image that is %s: INVALID_INPUT with the leading-dash message, not INTERNAL_ERROR, one failed row without registry or image",
    async (_label, value) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://reg", {
            ...DOCKER_ACTION,
            image: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message === "docker image reference must not start with '-'").toBe(true);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "docker_registry",
        operation: "pull",
        error: ErrorCode.INVALID_INPUT,
      });
    },
  );
});

const NON_STRING_HOSTS: ReadonlyArray<readonly [string, unknown]> = [
  ["a number", 123],
  ["null", null],
  ["an object", {}],
  ["an array", ["db.example:5432"]],
];

const HOST_TYPE_MESSAGE = "host must be a string";

const DATABASE_ACTION: UseSecretAction = {
  type: "database",
  engine: "postgresql",
  host: "db.example.com",
  database: "app",
  query: "SELECT 1",
};

function installDatabaseDouble(e: VaultEngine): MockAdapter {
  const mock = new MockAdapter({ rows: [] });
  const internals = internalsOf<{
    auditLogger: AuditLogger;
    databaseInjector: DatabaseInjector;
  }>(e);
  internals.databaseInjector = new DatabaseInjector(internals.auditLogger, { postgresql: mock });
  return mock;
}

describe("useSecret (database) — a non-string host of an unparsed caller is refused in core", () => {
  beforeEach(async () => {
    await initWithSecret("db", "admin:dbpass");
    await engine.setInjectionPolicy("secret://db", { host_allowlist: ["db.example.com"] });
  });

  it.each(NON_STRING_HOSTS)(
    "a host that is %s: INVALID_DATABASE_CONFIG, not INTERNAL_ERROR, one failed row without host, no connect",
    async (_label, value) => {
      const mock = installDatabaseDouble(engine);
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://db", {
            ...DATABASE_ACTION,
            host: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_DATABASE_CONFIG,
      );
      expect(err.message === HOST_TYPE_MESSAGE).toBe(true);
      expect(mock.lastConnect).toBeUndefined();
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "database",
        engine: "postgresql",
        database: "app",
        error: ErrorCode.INVALID_DATABASE_CONFIG,
      });
    },
  );

  it("an embedded port out of range: INVALID_DATABASE_CONFIG as today, exactly one failed row, no connect", async () => {
    const mock = installDatabaseDouble(engine);
    const err = await expectVaultError(
      () =>
        engine.useSecret("secret://db", {
          ...DATABASE_ACTION,
          host: "db.example:99999",
        } as UseSecretAction),
      ErrorCode.INVALID_DATABASE_CONFIG,
    );
    expect(err.message).toBe("embedded port out of range (1-65535)");
    expect(mock.lastConnect).toBeUndefined();
    const rows = useOutcomes(engine);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail).toStrictEqual({
      context: "database",
      engine: "postgresql",
      database: "app",
      host: "db.example:99999",
      error: ErrorCode.INVALID_DATABASE_CONFIG,
    });
  });

  it("control: a string host outside the allowlist keeps today's outcome, message and row", async () => {
    const mock = installDatabaseDouble(engine);
    const err = await expectVaultError(
      () =>
        engine.useSecret("secret://db", {
          ...DATABASE_ACTION,
          host: "unlisted.example.net",
        } as UseSecretAction),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toBe("Host not in secret allowlist: unlisted.example.net:5432");
    expect(mock.lastConnect).toBeUndefined();
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "database",
          engine: "postgresql",
          database: "app",
          host: "unlisted.example.net",
          port: 5432,
          error: ErrorCode.HOST_NOT_ALLOWED,
        },
      },
    ]);
  });
});

describe("useSecret (smtp) — a non-string host of an unparsed caller is refused in core", () => {
  let sends: SmtpSendOptions[];

  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
    await engine.setInjectionPolicy("secret://mail", { host_allowlist: ["smtp.example.com"] });
    sends = [];
    internalsOf<{ smtpInjector: SmtpRunner }>(engine).smtpInjector = new SmtpInjector({
      sendSmtp: (opts) => {
        sends.push(opts);
        return Promise.resolve({ accepted: 1, messageId: null });
      },
    });
  });

  it.each(NON_STRING_HOSTS)(
    "a host that is %s: INVALID_INPUT, not FILE_IO_ERROR, one failed row without host, unsent",
    async (_label, value) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://mail", {
            ...SMTP_ACTION,
            host: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message === HOST_TYPE_MESSAGE).toBe(true);
      expect(sends).toEqual([]);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "smtp",
        from: "ops@example.com",
        recipients: ["dev@example.com"],
        attachment_paths: [],
        attachment_total_bytes: 0,
        error: ErrorCode.INVALID_INPUT,
      });
    },
  );

  it("control: a string host outside the allowlist keeps today's outcome, message and row", async () => {
    const err = await expectVaultError(
      () => engine.useSecret("secret://mail", { ...SMTP_ACTION, host: "unlisted.example.net" }),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toBe("Host not in secret allowlist: unlisted.example.net:465");
    expect(sends).toEqual([]);
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "smtp",
          host: "unlisted.example.net",
          port: 465,
          from: "ops@example.com",
          recipients: ["dev@example.com"],
          attachment_paths: [],
          attachment_total_bytes: 0,
          error: ErrorCode.HOST_NOT_ALLOWED,
        },
      },
    ]);
  });
});

describe("useSecret (smtp) — the arm reads only a node:fs system error as an attachment failure", () => {
  beforeEach(async () => {
    await initWithSecret("mail", "ops@example.com:mailpass");
  });

  it("a raw TypeError out of the injector reads INTERNAL_ERROR, one failed row", async () => {
    installSeams(engine, {
      smtp: () => {
        throw new TypeError("Cannot read properties of undefined (reading 'length')");
      },
    });

    const err = await expectVaultError(
      () => engine.useSecret("secret://mail", SMTP_ACTION),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).toBe("the injection context failed unexpectedly");
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "smtp",
          host: "smtp.example.com",
          port: 465,
          from: "ops@example.com",
          recipients: ["dev@example.com"],
          attachment_paths: [],
          attachment_total_bytes: 0,
          error: ErrorCode.INTERNAL_ERROR,
        },
      },
    ]);
  });

  it("control: a raw error whose code is ENOENT reads FILE_IO_ERROR 'an attachment could not be read', one failed row", async () => {
    installSeams(engine, {
      smtp: () => {
        throw Object.assign(new Error("ENOENT: no such file or directory"), { code: "ENOENT" });
      },
    });

    const err = await expectVaultError(
      () => engine.useSecret("secret://mail", SMTP_ACTION),
      ErrorCode.FILE_IO_ERROR,
    );

    expect(err.message).toBe("an attachment could not be read");
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "smtp",
          host: "smtp.example.com",
          port: 465,
          from: "ops@example.com",
          recipients: ["dev@example.com"],
          attachment_paths: [],
          attachment_total_bytes: 0,
          error: ErrorCode.FILE_IO_ERROR,
        },
      },
    ]);
  });
});

describe("useSecret (imap) — a non-string host of an unparsed caller is refused in core", () => {
  let connects: ImapConnectOptions[];

  beforeEach(async () => {
    await initWithSecret("inbox", "ops@example.com:mailpass");
    await engine.setInjectionPolicy("secret://inbox", { host_allowlist: ["imap.example.com"] });
    connects = [];
    internalsOf<{ imapInjector: ImapRunner }>(engine).imapInjector = new ImapInjector({
      connectImap: (opts) => {
        connects.push(opts);
        return Promise.reject(new Error("connectImap must not be called"));
      },
    });
  });

  it.each(NON_STRING_HOSTS)(
    "a host that is %s: INVALID_INPUT, not INTERNAL_ERROR, one failed row without host, no connect",
    async (_label, value) => {
      const err = await expectVaultError(
        () =>
          engine.useSecret("secret://inbox", {
            ...IMAP_ACTION,
            host: value,
          } as unknown as UseSecretAction),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message === HOST_TYPE_MESSAGE).toBe(true);
      expect(connects).toEqual([]);
      const rows = useOutcomes(engine);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.success).toBe(false);
      expect(rows[0]?.detail).toStrictEqual({
        context: "imap",
        mailbox: "INBOX",
        operation: "search",
        uid_count: 0,
        error: ErrorCode.INVALID_INPUT,
      });
    },
  );

  it("control: a string host outside the allowlist keeps today's outcome, message and row", async () => {
    const err = await expectVaultError(
      () => engine.useSecret("secret://inbox", { ...IMAP_ACTION, host: "unlisted.example.net" }),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toBe("Host not in secret allowlist: unlisted.example.net:993");
    expect(connects).toEqual([]);
    expect(useOutcomes(engine)).toEqual([
      {
        success: false,
        detail: {
          context: "imap",
          host: "unlisted.example.net",
          port: 993,
          mailbox: "INBOX",
          operation: "search",
          uid_count: 0,
          error: ErrorCode.HOST_NOT_ALLOWED,
        },
      },
    ]);
  });
});

// ---------------------------------------------------------------------------
// Redis/Mongo route through the EXISTING database arm (no new arm)
// ---------------------------------------------------------------------------

describe("redis/mongodb route through the existing database arm", () => {
  beforeEach(async () => {
    await initWithSecret("kv", "default:kvpass");
    await engine.setInjectionPolicy("secret://kv", { host_allowlist: ["cache.internal:6379"] });
  });

  it("audits a refused redis action under the database context", async () => {
    await expect(
      engine.useSecret("secret://kv", {
        type: "database",
        engine: "redis",
        host: "8.8.8.8",
        database: "0",
        command: ["GET", "key"],
      }),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });

    const row = useOutcomes(engine, false)[0];
    expect(row?.detail?.context).toBe("database");
    expect(row?.detail?.engine).toBe("redis");
  });

  it("audits a refused mongodb action under the database context", async () => {
    await expect(
      engine.useSecret("secret://kv", {
        type: "database",
        engine: "mongodb",
        host: "8.8.8.8",
        database: "app",
        command: { ping: 1 },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });

    const row = useOutcomes(engine, false)[0];
    expect(row?.detail?.context).toBe("database");
    expect(row?.detail?.engine).toBe("mongodb");
  });
});

// ---------------------------------------------------------------------------
// The thrown-error choke point
// ---------------------------------------------------------------------------

const VALUE = "tok-4b1d-secret-value";

describe("useSecret — thrown-error choke point", () => {
  const throwCarryingValue = (): never => {
    throw new VaultError(ErrorCode.GIT_OPERATION_FAILED, `fatal: ${VALUE}`, { where: VALUE });
  };

  // `failedRows` is the arm's own bookkeeping, not the choke point's: only the
  // sftp arm audits inside the engine, so the four injector-audited arms leave
  // no row once their injector is replaced by a throwing fake.
  const cases: [string, UseSecretAction, SeamOutcomes, number][] = [
    [
      "process",
      { type: "process", command: "x", env_var: "T" },
      { process: throwCarryingValue },
      0,
    ],
    [
      "git",
      { type: "git", operation: "clone", repository: "https://8.8.8.8/o/r.git" },
      { git: throwCarryingValue },
      0,
    ],
    [
      "ssh",
      { type: "ssh", host: "h.example", user: "u", command: "id" },
      { ssh: throwCarryingValue },
      0,
    ],
    [
      "sftp",
      { type: "sftp", host: "h.example", user: "u", operation: "list", remote_path: "/" },
      { sftp: throwCarryingValue },
      1,
    ],
    [
      "database",
      { type: "database", engine: "postgresql", host: "8.8.8.8", database: "d", query: "select 1" },
      { database: throwCarryingValue },
      0,
    ],
  ];

  it.each(cases)(
    "%s: a VaultError carrying the value is rethrown redacted, code preserved",
    async (_kind, action, outcomes, failedRows) => {
      await initWithSecret("k", VALUE);
      installSeams(engine, outcomes);

      const err = await expectVaultError(
        () => engine.useSecret("secret://k", action),
        ErrorCode.GIT_OPERATION_FAILED,
      );

      expectAbsent(err.message, VALUE, "the error message");
      expectAbsent(JSON.stringify(err.details ?? {}), VALUE, "the details");
      expect(err.message).toContain("[REDACTED]");
      expect(useOutcomes(engine, false)).toHaveLength(failedRows);
    },
  );

  it("a one-character value is still stripped at the choke point", async () => {
    // a, c, d, e and t: the upper-case pass of the value's hex-like forms
    // would cut into "[REDACTED]" itself.
    const letters = "bfghijklmnopqrsuvwxyz";
    const letter = letters.charAt(randomInt(letters.length));
    await initWithSecret("k", letter);
    installSeams(engine, {
      git: () => {
        throw new VaultError(ErrorCode.GIT_OPERATION_FAILED, `-> ${letter}`);
      },
    });

    const err = await expectVaultError(
      () =>
        engine.useSecret("secret://k", {
          type: "git",
          operation: "clone",
          repository: "https://8.8.8.8/o/r.git",
        }),
      ErrorCode.GIT_OPERATION_FAILED,
    );

    expectAbsent(err.message, letter, "the error message");
    expect(err.message).toBe("-> [REDACTED]");
  });

  it("a raw Error out of the git seam becomes a value-free INTERNAL_ERROR with one failed secret.use row", async () => {
    await initWithSecret("k", VALUE);
    installSeams(engine, {
      git: () => {
        throw new Error(`ENOENT ${VALUE}`);
      },
    });

    const err = await expectVaultError(
      () =>
        engine.useSecret("secret://k", {
          type: "git",
          operation: "clone",
          repository: "https://8.8.8.8/o/r.git",
        }),
      ErrorCode.INTERNAL_ERROR,
    );

    expectAbsent(err.message, VALUE);

    const failed = useOutcomes(engine, false);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.detail).toMatchObject({ context: "git", error: ErrorCode.INTERNAL_ERROR });
  });
});

describe("useSecret — status precedes the pre-decrypt guards", () => {
  it("an expired-but-untransitioned secret × imap tls:false reports SECRET_EXPIRED and transitions", async () => {
    await engine.initVault("password");
    await engine.createSecret({
      name: "inbox",
      type: "api_key",
      value: new Uint8Array(Buffer.from("ops@example.com:mailpass")),
      expiresAt: Date.now() - 1_000,
    });
    await engine.setConnectionConfig("secret://inbox", { mail: { tls: false } });
    const calls = installSeams(engine, {});

    await expectVaultError(
      () => engine.useSecret("secret://inbox", IMAP_ACTION),
      ErrorCode.SECRET_EXPIRED,
    );

    expect(calls.imap).toHaveLength(0);
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE })).toHaveLength(1);
    const failed = useOutcomes(engine, false);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.detail).toMatchObject({
      context: "imap",
      error: ErrorCode.SECRET_EXPIRED,
    });
    expect((await engine.getSecretInfo("secret://inbox")).status).toBe("expired");
  });

  it("a PENDING OAuth secret × imap reports OAUTH_NOT_CONFIGURED, not INVALID_INPUT", async () => {
    await engine.initVault("password");
    const { handle } = await engine.createOAuthSecret("mailbox", {
      provider: "google",
      grant_type: "client_credentials",
      token_endpoint: "https://oauth.example.com/token",
      client_id: "cid",
    });
    const calls = installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret(handle, IMAP_ACTION),
      ErrorCode.OAUTH_NOT_CONFIGURED,
    );

    expect(err.message).toBe("OAuth not configured for secret: OAuth flow not completed");
    expect(calls.imap).toHaveLength(0);
  });

  // Deferred creation (thesis 04) — "a use_secret invocation against a
  // pending handle fails", for a non-OAuth type.
  it("a PENDING non-OAuth secret × smtp reports SECRET_VALUE_REQUIRED with one failed secret.use row", async () => {
    await engine.initVault("password");
    await engine.createSecret({ name: "deferred", type: "api_key" });
    const calls = installSeams(engine, {});

    const err = await expectVaultError(
      () => engine.useSecret("secret://deferred", SMTP_ACTION),
      ErrorCode.SECRET_VALUE_REQUIRED,
    );

    expect(err.message).toBe("Secret secret://deferred has no value set");
    expect(calls.smtp).toHaveLength(0);
    expect(useOutcomes(engine)).toHaveLength(1);
    expect(useOutcomes(engine, false)[0]?.detail).toMatchObject({
      context: "smtp",
      error: ErrorCode.SECRET_VALUE_REQUIRED,
    });
  });

  it("the deferred-creation sequence: the pending handle refuses, and the value supplied later serves it", async () => {
    await engine.initVault("password");
    await engine.createSecret({ name: "deferred", type: "api_key" });
    const calls = installSeams(engine, {});

    await expectVaultError(
      () => engine.useSecret("secret://deferred", SMTP_ACTION),
      ErrorCode.SECRET_VALUE_REQUIRED,
    );
    await engine.setSecretValue(
      "secret://deferred",
      new Uint8Array(Buffer.from("ops@example.com:supplied-later")),
    );
    const res = await engine.useSecret("secret://deferred", SMTP_ACTION);

    expect(res.type).toBe("smtp");
    expect(calls.smtp.map((call) => call.secretValue)).toEqual(["ops@example.com:supplied-later"]);
    expect(useOutcomes(engine, false)).toHaveLength(1);
    expect(useOutcomes(engine, true)).toHaveLength(1);
  });

  it("a revoked secret × smtp starttls with tls:false reports SECRET_REVOKED", async () => {
    await initWithSecret("outbox", "ops@example.com:mailpass");
    await engine.setConnectionConfig("secret://outbox", { mail: { tls: false } });
    await engine.revokeSecret("secret://outbox");
    const calls = installSeams(engine, {});

    await expectVaultError(
      () => engine.useSecret("secret://outbox", { ...SMTP_ACTION, security: "starttls" }),
      ErrorCode.SECRET_REVOKED,
    );
    expect(calls.smtp).toHaveLength(0);
  });

  it("an expired secret × docker isolation reports SECRET_EXPIRED before the isolation refusal", async () => {
    await engine.initVault("password");
    await engine.createSecret({
      name: "reg",
      type: "api_key",
      value: new Uint8Array(Buffer.from("robot:regpass")),
      expiresAt: Date.now() - 1_000,
    });
    await engine.setInjectionPolicy("secret://reg", { network_isolation: true });

    await expectVaultError(
      () => engine.useSecret("secret://reg", DOCKER_ACTION),
      ErrorCode.SECRET_EXPIRED,
    );
    const failed = useOutcomes(engine, false);
    expect(failed).toHaveLength(1);
    expect(failed[0]?.detail).toMatchObject({
      context: "docker_registry",
      error: ErrorCode.SECRET_EXPIRED,
    });
    expect(failed.some((r) => r.detail?.error === ErrorCode.NETWORK_ISOLATION_UNAVAILABLE)).toBe(
      false,
    );
  });

  it("control: an ACTIVE secret still refuses the architectural conflict with INVALID_INPUT", async () => {
    await initWithSecret("inbox2", "ops@example.com:mailpass");
    await engine.setConnectionConfig("secret://inbox2", { mail: { tls: false } });
    installSeams(engine, {});

    await expectVaultError(
      () => engine.useSecret("secret://inbox2", IMAP_ACTION),
      ErrorCode.INVALID_INPUT,
    );
  });
});

describe("useSecret — sanitized rides the success row", () => {
  it("sftp: the row carries sanitized: true when the executor redacted", async () => {
    await initWithSecret("deploy", "FAKE-PRIVATE-KEY-PEM");
    installSeams(engine, {
      sftp: { type: "sftp", exit_code: 0, stdout: "file1\n", stderr: "" },
      sftpSanitized: true,
    });
    await engine.useSecret("secret://deploy", SFTP_ACTION);
    expect(useOutcomes(engine, true)[0]?.detail).toMatchObject({
      context: "sftp",
      sanitized: true,
    });
  });

  it("imap: the row carries sanitized: true when the injector redacted", async () => {
    await initWithSecret("inbox", "ops@example.com:mailpass");
    installSeams(engine, { imapSanitized: true });
    await engine.useSecret("secret://inbox", IMAP_ACTION);
    expect(useOutcomes(engine, true)[0]?.detail).toMatchObject({
      context: "imap",
      sanitized: true,
    });
  });

  it("websocket: the row carries sanitized: true when the executor redacted", async () => {
    await initWithSecret("stream", WS_TOKEN);
    installSeams(engine, { wsSanitized: true });
    await engine.useSecret("secret://stream", WS_ACTION);
    expect(useOutcomes(engine, true)[0]?.detail).toMatchObject({
      context: "websocket",
      sanitized: true,
    });
  });

  it("websocket: the key is absent when nothing was redacted", async () => {
    await initWithSecret("stream", WS_TOKEN);
    installSeams(engine, {});
    await engine.useSecret("secret://stream", WS_ACTION);
    expect("sanitized" in (useOutcomes(engine, true)[0]?.detail ?? {})).toBe(false);
  });

  it("docker: the row carries sanitized: true when the executor redacted", async () => {
    await initWithSecret("reg", "robot:regpass");
    installSeams(engine, {
      docker: {
        type: "docker_registry",
        operation: "pull",
        exit_code: 0,
        stdout: "Pulled",
        stderr: "",
      },
      dockerSanitized: true,
    });
    await engine.useSecret("secret://reg", DOCKER_ACTION);
    expect(useOutcomes(engine, true)[0]?.detail).toMatchObject({
      context: "docker_registry",
      sanitized: true,
    });
  });

  it("docker: the key is absent when nothing was redacted", async () => {
    await initWithSecret("reg", "robot:regpass");
    installSeams(engine, {
      docker: {
        type: "docker_registry",
        operation: "pull",
        exit_code: 0,
        stdout: "Pulled\n",
        stderr: "",
      },
    });
    await engine.useSecret("secret://reg", DOCKER_ACTION);
    expect(useOutcomes(engine, true)).toHaveLength(1);
    expect("sanitized" in (useOutcomes(engine, true)[0]?.detail ?? {})).toBe(false);
  });
});
