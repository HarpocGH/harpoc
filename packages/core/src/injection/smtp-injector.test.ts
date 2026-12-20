import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicy, InjectionPolicyInput, SmtpAction, SmtpResult } from "@harpoc/shared";
import {
  ActionType,
  ErrorCode,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENT_TOTAL_BYTES,
  MAX_SMTP_ATTACHMENTS,
  VaultError,
  injectionPolicyInputSchema,
} from "@harpoc/shared";
import type { SmtpSendOptions } from "./mail/smtp-client.js";
import type { MailTlsConfig, SmtpInjectorDeps, SmtpOAuth } from "./smtp-injector.js";
import { SmtpInjector, buildSmtpAuditDetails, executeSmtpAction } from "./smtp-injector.js";
import { validateHostPort } from "./url-validator.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";

const TEST_ZONE = vi.hoisted(() => ".example.test");

vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return {
    ...actual,
    validateHostPort: vi.fn(async (...args: Parameters<typeof actual.validateHostPort>) =>
      args[0].endsWith(TEST_ZONE)
        ? { host: args[0], port: args[1], resolvedAddress: "203.0.113.7" }
        : actual.validateHostPort(...args),
    ),
  };
});

const SECRET = "smtpuser:smtppass";
const IGNORED_PASSWORD = "ignored-pass";
const OAUTH_TOKEN = "tok-abc123";
const PASSWORD_HALF = "s3cr3tpass";
const FLOOR_USERNAME = "abc";
const ARM_PASSWORD = "s3cr3t";
const MAIL_DIR = process.platform === "win32" ? "C:\\mail" : "/mail";

/** Build a full SmtpAction from a partial (bypasses the schema — the injector
 * receives an already-validated action; tests exercise its own guards). */
function baseAction(partial: Record<string, unknown> = {}): SmtpAction {
  return {
    type: ActionType.SMTP,
    host: "127.0.0.1",
    security: "tls",
    from: "sender@example.com",
    to: ["to@example.com"],
    subject: "hi",
    text: "body",
    ...partial,
  } as unknown as SmtpAction;
}

function basePolicy(partial: Partial<InjectionPolicyInput> = {}): InjectionPolicy {
  return injectionPolicyInputSchema.parse({
    host_allowlist: ["127.0.0.1"],
    ...partial,
  });
}

/** Fake sendSmtp that records every call and reports all recipients accepted. */
function makeFakeSend(): {
  fn: NonNullable<SmtpInjectorDeps["sendSmtp"]>;
  calls: SmtpSendOptions[];
} {
  const calls: SmtpSendOptions[] = [];
  const fn: NonNullable<SmtpInjectorDeps["sendSmtp"]> = (opts) => {
    calls.push(opts);
    return Promise.resolve({ accepted: opts.envelope.recipients.length, messageId: null });
  };
  return { fn, calls };
}

/** A realpath/stat/readFile triple that throws if ever touched — proves no file was examined. */
function throwingFsProbe(
  probed: string[],
): Required<Pick<SmtpInjectorDeps, "realpath" | "stat" | "readFile">> {
  return {
    realpath: (p: string) => {
      probed.push(p);
      return Promise.reject(new Error("realpath must not be reached"));
    },
    stat: (p: string) => {
      probed.push(p);
      return Promise.reject(new Error("stat must not be reached"));
    },
    readFile: (p: string) => {
      probed.push(p);
      return Promise.reject(new Error("readFile must not be reached"));
    },
  };
}

function firstCall(calls: SmtpSendOptions[]): SmtpSendOptions {
  expect(calls.length).toBeGreaterThan(0);
  return calls[0] as SmtpSendOptions;
}

describe("SmtpInjector — refusal ordering (security guardrails)", () => {
  it("attachments without a recipient allowlist refuse BEFORE any file read", async () => {
    const probed: string[] = [];
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn, ...throwingFsProbe(probed) });

    await expect(
      injector.run(
        baseAction({ attachments: [{ path: "/secrets/id_rsa" }] }),
        SECRET,
        basePolicy({ smtp_recipient_allowlist: [] }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.ATTACHMENT_POLICY_REQUIRED });

    expect(probed).toEqual([]);
    expect(calls).toEqual([]);
  });

  it("the host allowlist is checked before the recipient rules", async () => {
    const probed: string[] = [];
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn, ...throwingFsProbe(probed) });

    // Empty recipient allowlist + attachments would otherwise be
    // ATTACHMENT_POLICY_REQUIRED — HOST_NOT_ALLOWED proves the host check fires first.
    await expect(
      injector.run(
        baseAction({ host: "unlisted.example.net", attachments: [{ path: "/x" }] }),
        SECRET,
        basePolicy({ host_allowlist: ["smtp.example.com"], smtp_recipient_allowlist: [] }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });

    expect(probed).toEqual([]);
    expect(calls).toEqual([]);
  });

  it("a configured allowlist constrains body-only sends too", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    await expect(
      injector.run(
        baseAction({ to: ["evil@other.com"], text: "x" }),
        SECRET,
        basePolicy({ smtp_recipient_allowlist: ["*@example.com"] }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.RECIPIENT_NOT_ALLOWED });

    expect(calls).toEqual([]);
  });

  it("the recipient check runs before the attachment caps (mismatch → RECIPIENT_NOT_ALLOWED)", async () => {
    const probed: string[] = [];
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn, ...throwingFsProbe(probed) });

    await expect(
      injector.run(
        baseAction({ to: ["evil@other.com"], attachments: [{ path: "/x" }] }),
        SECRET,
        basePolicy({ smtp_recipient_allowlist: ["*@example.com"] }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.RECIPIENT_NOT_ALLOWED });

    expect(probed).toEqual([]);
  });

  it("an allowlisted private target is refused SSRF_BLOCKED before any send", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    await expectVaultError(
      () =>
        injector.run(
          baseAction({ host: "10.0.0.1" }),
          SECRET,
          basePolicy({ host_allowlist: ["10.0.0.1"] }),
          undefined,
          undefined,
        ),
      ErrorCode.SSRF_BLOCKED,
    );
    expect(calls).toEqual([]);
  });

  it("an aborted signal sends nothing", async () => {
    const controller = new AbortController();
    const real = await vi.importActual<typeof import("./url-validator.js")>("./url-validator.js");
    vi.mocked(validateHostPort).mockImplementationOnce(async (host, port) => {
      const answer = await real.validateHostPort(host, port);
      controller.abort();
      return answer;
    });
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    await expectVaultError(
      () =>
        injector.run(baseAction(), SECRET, basePolicy({}), undefined, undefined, controller.signal),
      ErrorCode.VAULT_LOCKED,
    );
    expect(calls.length).toBe(0);
  });
});

describe("SmtpInjector — attachment caps (vault-authored reasons only)", () => {
  it("refuses more than the attachment count cap", async () => {
    const probed: string[] = [];
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn, ...throwingFsProbe(probed) });
    const attachments = Array.from({ length: MAX_SMTP_ATTACHMENTS + 1 }, (_v, i) => ({
      path: `/f${i}`,
    }));

    const err = await expectVaultError(
      () =>
        injector.run(
          baseAction({ attachments }),
          SECRET,
          basePolicy({ smtp_recipient_allowlist: ["*@example.com"] }),
          undefined,
          undefined,
        ),
      ErrorCode.ATTACHMENT_REJECTED,
    );
    // Count guard fires before any stat, and the reason names no path.
    expect(probed).toEqual([]);
    expect(err.message).not.toContain("/f0");
  });

  it("refuses a single file over the per-file byte cap (reason is a policy string)", async () => {
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({
      sendSmtp: fn,
      realpath: (p: string) => Promise.resolve(p),
      stat: () => Promise.resolve({ size: MAX_ATTACHMENT_BYTES + 1, isFile: () => true }),
      readFile: () => Promise.reject(new Error("must not read an over-cap file")),
    });

    const err = await expectVaultError(
      () =>
        injector.run(
          baseAction({ attachments: [{ path: join(MAIL_DIR, "big.bin") }] }),
          SECRET,
          basePolicy({ smtp_recipient_allowlist: ["*@example.com"], local_dirs: [MAIL_DIR] }),
          undefined,
          undefined,
        ),
      ErrorCode.ATTACHMENT_REJECTED,
    );
    expect(err.message).toBe(
      `Attachment rejected: an attachment exceeds the ${MAX_ATTACHMENT_BYTES}-byte per-file limit`,
    );
    expect(err.message).not.toContain("big.bin");
  });

  it("refuses when the total across files exceeds the message cap", async () => {
    const { fn } = makeFakeSend();
    const per = 9 * 1024 * 1024; // 9 MiB each, three files → 27 MiB > 25 MiB
    const injector = new SmtpInjector({
      sendSmtp: fn,
      realpath: (p: string) => Promise.resolve(p),
      stat: () => Promise.resolve({ size: per, isFile: () => true }),
      readFile: () => Promise.reject(new Error("must not read once total exceeded")),
    });

    const err = await expectVaultError(
      () =>
        injector.run(
          baseAction({
            attachments: ["a", "b", "c"].map((name) => ({ path: join(MAIL_DIR, name) })),
          }),
          SECRET,
          basePolicy({ smtp_recipient_allowlist: ["*@example.com"], local_dirs: [MAIL_DIR] }),
          undefined,
          undefined,
        ),
      ErrorCode.ATTACHMENT_REJECTED,
    );
    expect(err.message).toBe(
      `Attachment rejected: attachments exceed the ${MAX_ATTACHMENT_TOTAL_BYTES}-byte per-message limit`,
    );
    expect(per * 3).toBeGreaterThan(MAX_ATTACHMENT_TOTAL_BYTES);
  });
});

describe("SmtpInjector — envelope and bcc", () => {
  it("bcc joins the envelope but never the message headers", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    const { result } = await injector.run(
      baseAction({
        to: ["a@example.com"],
        cc: ["c@example.com"],
        bcc: ["hidden@secret.example"],
        text: "hi",
      }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );

    const opts = firstCall(calls);
    expect(opts.envelope.recipients).toEqual(
      expect.arrayContaining(["a@example.com", "c@example.com", "hidden@secret.example"]),
    );
    // The assembled message never carries the bcc address or a Bcc header.
    expect(opts.message).not.toContain("hidden@secret.example");
    expect(opts.message.toLowerCase()).not.toContain("bcc:");
    // To/Cc DO appear in the headers.
    expect(opts.message).toContain("a@example.com");
    expect(opts.message).toContain("c@example.com");
    expect(result.accepted).toBe(3);
  });

  it("returns the assembled Message-ID as message_id", async () => {
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    const { result } = await injector.run(
      baseAction(),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(result.message_id).toMatch(/^<.+@harpoc\.local>$/);
  });

  it("a live signal sends as before", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    const { result } = await injector.run(
      baseAction(),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
      new AbortController().signal,
    );
    expect(calls.length).toBe(1);
    expect(result.accepted).toBe(1);
  });
});

describe("SmtpInjector — auth arms", () => {
  it("uses XOAUTH2 when an oauth token is provided; the secret password never appears", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    await injector.run(baseAction(), "ignored-user:ignored-pass", basePolicy({}), undefined, {
      accessToken: "tok-abc123",
      username: "oauth-user@example.com",
    });

    const auth = firstCall(calls).auth;
    expectAbsent(JSON.stringify(auth), IGNORED_PASSWORD);
    expect(auth).toEqual({
      kind: "xoauth2",
      username: "oauth-user@example.com",
      accessToken: OAUTH_TOKEN,
    });
  });

  it("uses the password arm from the secret value when no oauth token; the token slot stays empty", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    await injector.run(baseAction(), "smtpuser:s3cr3t", basePolicy({}), undefined, undefined);

    const auth = firstCall(calls).auth;
    expect(auth).toEqual({ kind: "password", username: "smtpuser", password: ARM_PASSWORD });
    expect(JSON.stringify(auth).includes("accessToken")).toBe(false);
  });

  it("refuses a secret value without a colon separator", async () => {
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    await expectVaultError(
      () => injector.run(baseAction(), "no-colon-here", basePolicy({}), undefined, undefined),
      ErrorCode.INVALID_INPUT,
    );
  });
});

describe("SmtpInjector — TLS and port derivation", () => {
  it("maps connection.tls === false to the plaintext opt-out", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    const connection: MailTlsConfig = { tls: false };
    await injector.run(baseAction(), SECRET, basePolicy({}), connection, undefined);
    expect(firstCall(calls).tls).toBe(false);
  });

  it("passes a custom CA through from the connection config", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    const connection: MailTlsConfig = { tls: { ca: "-----BEGIN CERT-----" } };
    await injector.run(baseAction(), SECRET, basePolicy({}), connection, undefined);
    expect(firstCall(calls).tls).toEqual({ ca: "-----BEGIN CERT-----" });
  });

  it("leaves tls unset for an undefined connection (system CAs)", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    await injector.run(baseAction(), SECRET, basePolicy({}), undefined, undefined);
    expect(firstCall(calls).tls).toBeUndefined();
  });

  it("defaults the port to 465 (tls) and 587 (starttls)", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    await injector.run(
      baseAction({ security: "tls" }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    await injector.run(
      baseAction({ security: "starttls" }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(calls[0]?.port).toBe(465);
    expect(calls[1]?.port).toBe(587);
  });

  it("honors an explicit port over the security default", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    await injector.run(
      baseAction({ port: 2525 }),
      SECRET,
      basePolicy({ host_allowlist: ["127.0.0.1:2525"] }),
      undefined,
      undefined,
    );
    expect(firstCall(calls).port).toBe(2525);
  });

  it("an action without security is sent over implicit TLS at 465, the schema's default", async () => {
    const { fn, calls } = makeFakeSend();
    await new SmtpInjector({ sendSmtp: fn }).run(
      baseAction({ security: undefined }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect({ port: calls[0]?.port, security: calls[0]?.security }).toEqual({
      port: 465,
      security: "tls",
    });
  });
});

const BARE_ENTRIES = [
  ["a bare host", "mail.example.test", "mail.example.test"],
  ["a bare address", "127.0.0.1", "127.0.0.1"],
  ["a *. pattern", "*.example.test", "mail.example.test"],
] as const;

const SECURITY_DEFAULTS = [
  ["tls", 465, 587],
  ["starttls", 587, 465],
] as const;

const SMTP_BARE_CASES = SECURITY_DEFAULTS.flatMap(([security, port, other]) =>
  BARE_ENTRIES.map(([label, entry, host]) => [security, port, label, entry, host, other] as const),
);

describe("SmtpInjector — a bare entry admits the default port of the action's security alone", () => {
  beforeEach(() => {
    vi.mocked(validateHostPort).mockReset();
  });

  it.each(SMTP_BARE_CASES)(
    "%s at its default %i, through %s: sent at that port",
    async (security, port, _label, entry, host) => {
      const { fn, calls } = makeFakeSend();
      await new SmtpInjector({ sendSmtp: fn }).run(
        baseAction({ host, security }),
        SECRET,
        basePolicy({ host_allowlist: [entry] }),
        undefined,
        undefined,
      );
      expect(calls.map((call) => [call.port, call.security])).toStrictEqual([[port, security]]);
    },
  );

  it.each(SMTP_BARE_CASES)(
    "%s at a port other than its default %i (the other leg's), through %s: HOST_NOT_ALLOWED in today's words, nothing sent, no lookup",
    async (security, _port, _label, entry, host, other) => {
      const { fn, calls } = makeFakeSend();
      const err = await expectVaultError(
        () =>
          new SmtpInjector({ sendSmtp: fn }).run(
            baseAction({ host, security, port: other }),
            SECRET,
            basePolicy({ host_allowlist: [entry] }),
            undefined,
            undefined,
          ),
        ErrorCode.HOST_NOT_ALLOWED,
      );
      expect(err.message).toBe(`Host not in secret allowlist: ${host}:${String(other)}`);
      expect(calls).toEqual([]);
      expect(vi.mocked(validateHostPort)).toHaveBeenCalledTimes(0);
    },
  );

  it.each(BARE_ENTRIES)(
    "tls with a host that embeds 2525, through %s: HOST_NOT_ALLOWED quoting the host as sent, nothing sent, no lookup",
    async (_label, entry, host) => {
      const { fn, calls } = makeFakeSend();
      const err = await expectVaultError(
        () =>
          new SmtpInjector({ sendSmtp: fn }).run(
            baseAction({ host: `${host}:2525` }),
            SECRET,
            basePolicy({ host_allowlist: [entry] }),
            undefined,
            undefined,
          ),
        ErrorCode.HOST_NOT_ALLOWED,
      );
      expect(err.message).toBe(`Host not in secret allowlist: ${host}:2525`);
      expect(calls).toEqual([]);
      expect(vi.mocked(validateHostPort)).toHaveBeenCalledTimes(0);
    },
  );

  it("a host:port entry admits its port where a bare entry of the same host would not", async () => {
    const { fn, calls } = makeFakeSend();
    await new SmtpInjector({ sendSmtp: fn }).run(
      baseAction({ host: "mail.example.test", port: 2525 }),
      SECRET,
      basePolicy({ host_allowlist: ["mail.example.test", "mail.example.test:2525"] }),
      undefined,
      undefined,
    );
    expect(calls.map((call) => call.port)).toStrictEqual([2525]);
  });
});

describe("SmtpInjector — error redaction and translation", () => {
  it("redacts the credential from a thrown delivery error", async () => {
    const injector = new SmtpInjector({
      sendSmtp: () =>
        Promise.reject(
          new VaultError(
            ErrorCode.SMTP_DELIVERY_FAILED,
            "SMTP delivery failed: relay said s3cr3tpass",
          ),
        ),
    });

    const err = await expectVaultError(
      () => injector.run(baseAction(), "smtpuser:s3cr3tpass", basePolicy({}), undefined, undefined),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );
    expectAbsent(err.message, PASSWORD_HALF);
  });

  it("redacts a username at the shared floor (MIN_REDACTABLE_FRAGMENT)", async () => {
    const injector = new SmtpInjector({
      sendSmtp: () =>
        Promise.reject(new VaultError(ErrorCode.SMTP_DELIVERY_FAILED, "relay rejected user abc")),
    });

    const err = await expectVaultError(
      () => injector.run(baseAction(), "abc:s3cr3tpass", basePolicy({}), undefined, undefined),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );

    expectAbsent(err.message, FLOOR_USERNAME);
    expect(err.message).toContain("[REDACTED]");
  });

  it("leaves a 1-2 char username unredacted (would shred unrelated output)", async () => {
    const injector = new SmtpInjector({
      sendSmtp: () =>
        Promise.reject(new VaultError(ErrorCode.SMTP_DELIVERY_FAILED, "relay rejected user ab")),
    });

    const err = await expectVaultError(
      () => injector.run(baseAction(), "ab:s3cr3tpass", basePolicy({}), undefined, undefined),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );

    expect(err.message).toBe("relay rejected user ab");
  });

  it("translates a reserved-header plain Error from assembleMessage into a VaultError", async () => {
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    // headers set a reserved field — mime.ts throws a plain Error; the injector
    // must not let a raw Error escape.
    await expectVaultError(
      () =>
        injector.run(
          baseAction({ headers: { Bcc: "smuggled@evil.example" } }),
          SECRET,
          basePolicy({}),
          undefined,
          undefined,
        ),
      ErrorCode.INVALID_INPUT,
    );
  });

  it("translates a malformed-header plain Error from assembleMessage into INVALID_INPUT", async () => {
    const { fn } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    await expect(
      injector.run(
        baseAction({ headers: { "To ": "smuggled@evil.example" } }),
        SECRET,
        basePolicy({}),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_INPUT });
  });
});

describe("buildSmtpAuditDetails", () => {
  it("names every attachment path and the total bytes", () => {
    const action = baseAction({
      to: ["a@example.com"],
      cc: ["c@example.com"],
      bcc: ["b@example.com"],
      attachments: [{ path: "/a.txt" }, { path: "/b.txt" }],
    });
    const details = buildSmtpAuditDetails(action, [
      { path: "/a.txt", bytes: 100 },
      { path: "/b.txt", bytes: 250 },
    ]);
    expect(details.attachment_paths).toEqual(["/a.txt", "/b.txt"]);
    expect(details.attachment_total_bytes).toBe(350);
    expect(details.recipients).toEqual(["a@example.com", "c@example.com", "b@example.com"]);
    expect(details.from).toBe("sender@example.com");
    expect(details.host).toBe("127.0.0.1");
  });

  it("run() returns audit details reflecting the resolved attachment bytes", async () => {
    const { fn } = makeFakeSend();
    const a = join(MAIL_DIR, "a.txt");
    const b = join(MAIL_DIR, "b.txt");
    const injector = new SmtpInjector({
      sendSmtp: fn,
      realpath: (p: string) => Promise.resolve(p),
      stat: (p: string) => Promise.resolve({ size: p === a ? 100 : 250, isFile: () => true }),
      readFile: (p: string) => Promise.resolve(Buffer.alloc(p === a ? 100 : 250)),
    });
    const { auditDetails } = await injector.run(
      baseAction({ attachments: [{ path: a }, { path: b }] }),
      SECRET,
      basePolicy({ smtp_recipient_allowlist: ["*@example.com"], local_dirs: [MAIL_DIR] }),
      undefined,
      undefined,
    );
    expect(auditDetails.attachment_paths).toEqual([a, b]);
    expect(auditDetails.attachment_total_bytes).toBe(350);
  });

  it("the success row names the envelope the send used, also for a recipient field that is no array", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    const action = {
      ...baseAction(),
      bcc: new Set(["hidden@example.com"]),
    } as unknown as SmtpAction;
    const { auditDetails } = await injector.run(
      action,
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    const envelope = firstCall(calls).envelope.recipients;
    expect(envelope).toContain("hidden@example.com");
    expect(auditDetails.recipients).toStrictEqual(envelope);
  });
});

describe("buildSmtpAuditDetails names the host as sent and the port a dial uses", () => {
  const PROJECTION = {
    from: "sender@example.com",
    recipients: ["to@example.com"],
    attachment_paths: [],
    attachment_total_bytes: 0,
  };

  it("a use of mail.example.com:465 at port 2525 names 2525 beside the host whole", () => {
    const action = baseAction({ host: "mail.example.com:465", port: 2525 });
    expect(buildSmtpAuditDetails(action, [])).toStrictEqual({
      host: "mail.example.com:465",
      port: 2525,
      ...PROJECTION,
    });
  });

  it.each([
    ["tls", "mail.example.com", 465],
    ["starttls", "mail.example.com", 587],
    [undefined, "mail.example.com", 465],
    ["starttls", "mail.example.com:2600", 2600],
  ])("security %s, host %s, no port sent: %i", (security, host, port) => {
    const action = baseAction({ host, security });
    expect(buildSmtpAuditDetails(action, [])).toStrictEqual({ host, port, ...PROJECTION });
  });

  it.each([
    ["a bracketed host", "[::1]:25", undefined],
    ["an embedded port out of range", "mail.example.com:70000", undefined],
    ["a sent port the test refuses", "mail.example.com:465", "2525"],
  ])("%s: the host as sent and no port", (_label, host, port) => {
    const action = baseAction({ host, port });
    expect(buildSmtpAuditDetails(action, [])).toStrictEqual({ host, ...PROJECTION });
  });

  it("run() hands the engine a success projection that names the port it sent at", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });
    const { auditDetails } = await injector.run(
      baseAction({ host: "127.0.0.1:2600" }),
      SECRET,
      basePolicy({ host_allowlist: ["127.0.0.1:2600"] }),
      undefined,
      undefined,
    );
    expect(firstCall(calls).port).toBe(2600);
    expect(auditDetails).toStrictEqual({ host: "127.0.0.1:2600", port: 2600, ...PROJECTION });
  });
});

describe("executeSmtpAction (free function, default deps)", () => {
  it("enforces the refusal ordering without reaching the network", async () => {
    // ATTACHMENT_POLICY_REQUIRED fires before any stat/read/socket, so the real
    // default deps are never exercised.
    await expect(
      executeSmtpAction(
        baseAction({ attachments: [{ path: "/x" }] }),
        SECRET,
        basePolicy({ smtp_recipient_allowlist: [] }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.ATTACHMENT_POLICY_REQUIRED });
  });

  it("pins the shared SmtpResult wire shape (compile-time)", () => {
    const oauth: SmtpOAuth | undefined = undefined;
    expect(oauth).toBeUndefined();
    // Compile-time pin against the shared import: the injector's exported
    // result type is shared's, never a local shadow.
    const result = { type: "smtp", accepted: 1, message_id: "x" } satisfies SmtpResult;
    expect(result.accepted).toBe(1);
    expect(typeof executeSmtpAction).toBe("function");
  });
});

const NON_STRING_HOSTS: ReadonlyArray<readonly [string, unknown]> = [
  ["a number", 123],
  ["null", null],
  ["an object", {}],
  ["an array", ["db.example:5432"]],
];

describe("SmtpInjector — a non-string host is refused before the allowlist", () => {
  it.each(NON_STRING_HOSTS)(
    "a host that is %s: INVALID_INPUT 'host must be a string', nothing read or sent",
    async (_label, value) => {
      const probed: string[] = [];
      const { fn, calls } = makeFakeSend();
      const injector = new SmtpInjector({ sendSmtp: fn, ...throwingFsProbe(probed) });

      const err = await expectVaultError(
        () =>
          injector.run(
            baseAction({ host: value }),
            SECRET,
            basePolicy({ host_allowlist: ["smtp.example.com"] }),
            undefined,
            undefined,
          ),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message === "host must be a string").toBe(true);
      expect(probed).toEqual([]);
      expect(calls).toEqual([]);
    },
  );

  it.each(NON_STRING_HOSTS)(
    "buildSmtpAuditDetails carries no host key for a host that is %s",
    (_label, value) => {
      const details = buildSmtpAuditDetails(baseAction({ host: value }), []);
      expect(details).toStrictEqual({
        from: "sender@example.com",
        recipients: ["to@example.com"],
        attachment_paths: [],
        attachment_total_bytes: 0,
      });
    },
  );

  it("buildSmtpAuditDetails names only the string members of recipient fields that are arrays", () => {
    const base = baseAction({});
    const action = {
      ...base,
      to: ["dev@example.com", 5, "dev@example.com"],
      cc: "cc@example.com",
      bcc: ["audit@example.com", null],
    } as unknown as SmtpAction;
    expect(buildSmtpAuditDetails(action, []).recipients).toStrictEqual([
      "dev@example.com",
      "audit@example.com",
    ]);
    for (const to of [undefined, null, 5, "dev@example.com", {}]) {
      const bare = { ...base, to, cc: 5, bcc: {} } as unknown as SmtpAction;
      expect(buildSmtpAuditDetails(bare, []).recipients).toStrictEqual([]);
    }
  });

  it("control: a string host outside the allowlist keeps today's outcome and message", async () => {
    const { fn, calls } = makeFakeSend();
    const injector = new SmtpInjector({ sendSmtp: fn });

    const err = await expectVaultError(
      () =>
        injector.run(
          baseAction({ host: "unlisted.example.net" }),
          SECRET,
          basePolicy({ host_allowlist: ["smtp.example.com"] }),
          undefined,
          undefined,
        ),
      ErrorCode.HOST_NOT_ALLOWED,
    );

    expect(err.message).toBe("Host not in secret allowlist: unlisted.example.net:465");
    expect(calls).toEqual([]);
  });
});

describe("SmtpInjector — an IPv6 literal host is refused before the allowlist", () => {
  it.each(["::1", "[::1]", "[::1]:465", "2001:db8::1:465"])(
    "%s, listed as written: INVALID_INPUT in its fixed words, nothing sent, no lookup",
    async (host) => {
      vi.mocked(validateHostPort).mockClear();
      const { fn, calls } = makeFakeSend();
      const injector = new SmtpInjector({ sendSmtp: fn });

      const err = await expectVaultError(
        () =>
          injector.run(
            baseAction({ host }),
            SECRET,
            basePolicy({ host_allowlist: [host] }),
            undefined,
            undefined,
          ),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message).toBe(
        "host must be a hostname or an IPv4 address, with an optional :<port>",
      );
      expect(calls).toEqual([]);
      expect(vi.mocked(validateHostPort)).toHaveBeenCalledTimes(0);
    },
  );
});
