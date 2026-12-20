import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ImapAction, ImapResult, InjectionPolicy, InjectionPolicyInput } from "@harpoc/shared";
import {
  ActionType,
  ErrorCode,
  VaultError,
  imapActionSchema,
  injectionPolicyInputSchema,
} from "@harpoc/shared";
import type { ImapConnectOptions, ImapMessage } from "./mail/imap-client.js";
import type {
  ImapClientLike,
  ImapInjectorDeps,
  ImapOAuth,
  ImapOperationFields,
} from "./imap-injector.js";
import { ImapInjector, buildImapAuditDetails, executeImapAction } from "./imap-injector.js";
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

const SECRET = "imapuser:imappass";

const NON_STRING_HOSTS: ReadonlyArray<readonly [string, unknown]> = [
  ["a number", 123],
  ["null", null],
  ["an object", {}],
  ["an array", ["db.example:5432"]],
];
const PASSWORD_HALF = "s3cr3tpass";
const FLOOR_USERNAME = "abc";
const IGNORED_PASSWORD = "ignored-pass";
const IGNORED_SECRET = "ignored-user:ignored-pass";
const OAUTH_TOKEN = "tok-abc123";
const ARM_PASSWORD = "s3cr3t";

/** Build a full ImapAction from a partial (bypasses the schema — the injector
 * receives an already-validated action; tests exercise its own guards). */
function baseAction(partial: Record<string, unknown> = {}): ImapAction {
  return {
    type: ActionType.IMAP,
    host: "127.0.0.1",
    port: 993,
    mailbox: "INBOX",
    operation: { kind: "search", unseen: true },
    ...partial,
  } as unknown as ImapAction;
}

function basePolicy(partial: Partial<InjectionPolicyInput> = {}): InjectionPolicy {
  return injectionPolicyInputSchema.parse({
    host_allowlist: ["127.0.0.1"],
    ...partial,
  });
}

interface FakeClient extends ImapClientLike {
  selectCalls: Array<{ mailbox: string; readOnly: boolean }>;
}

/** A fake ImapClientLike recording every call; each method resolves to a
 * caller-supplied canned value where relevant. */
function makeFakeClient(overrides: Partial<ImapClientLike> = {}): FakeClient {
  const selectCalls: Array<{ mailbox: string; readOnly: boolean }> = [];
  return {
    selectCalls,
    select: (mailbox: string, readOnly: boolean) => {
      selectCalls.push({ mailbox, readOnly });
      return Promise.resolve({ exists: 0 });
    },
    searchUids: () => Promise.resolve([1, 2, 3]),
    fetch: () => Promise.resolve([]),
    store: (uids: number[]) => Promise.resolve(uids.length),
    move: (uids: number[]) => Promise.resolve(uids.length),
    copy: (uids: number[]) => Promise.resolve(uids.length),
    expunge: () => Promise.resolve(0),
    logout: () => Promise.resolve(),
    ...overrides,
  };
}

/** connectImap fake that fails the test if it is ever invoked — proves a
 * refused mutation never opens a socket. */
function connectMustNotBeCalled(): {
  fn: NonNullable<ImapInjectorDeps["connectImap"]>;
  calls: number[];
} {
  const calls: number[] = [];
  const fn: NonNullable<ImapInjectorDeps["connectImap"]> = () => {
    calls.push(1);
    throw new Error("connectImap must not be called");
  };
  return { fn, calls };
}

function connectReturning(client: ImapClientLike): {
  fn: NonNullable<ImapInjectorDeps["connectImap"]>;
  opts: ImapConnectOptions[];
} {
  const opts: ImapConnectOptions[] = [];
  const fn: NonNullable<ImapInjectorDeps["connectImap"]> = (o) => {
    opts.push(o);
    return Promise.resolve(client);
  };
  return { fn, opts };
}

describe("ImapInjector — imap_read_only mutation gate (fires before any socket)", () => {
  const mutationKinds: Array<{ kind: string; operation: Record<string, unknown> }> = [
    { kind: "store", operation: { kind: "store", uids: [1], add_flags: ["\\Seen"] } },
    { kind: "move", operation: { kind: "move", uids: [1], target_mailbox: "Archive" } },
    { kind: "copy", operation: { kind: "copy", uids: [1], target_mailbox: "Archive" } },
    { kind: "expunge", operation: { kind: "expunge" } },
  ];

  for (const { kind, operation } of mutationKinds) {
    it(`refuses '${kind}' under imap_read_only with IMAP_MUTATION_NOT_ALLOWED, zero connections`, async () => {
      const { fn, calls } = connectMustNotBeCalled();
      const injector = new ImapInjector({ connectImap: fn });

      await expect(
        injector.run(
          baseAction({ operation }),
          SECRET,
          basePolicy({ imap_read_only: true }),
          undefined,
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.IMAP_MUTATION_NOT_ALLOWED });

      expect(calls).toEqual([]);
    });
  }

  it("allows a mutation when imap_read_only is false", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const { result } = await injector.run(
      baseAction({ operation: { kind: "expunge" } }),
      SECRET,
      basePolicy({ imap_read_only: false }),
      undefined,
      undefined,
    );
    expect(result).toEqual({ type: "imap", operation: "expunge", affected: 0 });
  });
});

describe("ImapInjector — a non-string host is refused before the allowlist", () => {
  it.each(NON_STRING_HOSTS)(
    "a host that is %s: INVALID_INPUT 'host must be a string', zero connections",
    async (_label, value) => {
      const { fn, calls } = connectMustNotBeCalled();
      const injector = new ImapInjector({ connectImap: fn });

      const err = await expectVaultError(
        () =>
          injector.run(
            baseAction({ host: value }),
            SECRET,
            basePolicy({ host_allowlist: ["imap.example.com"] }),
            undefined,
            undefined,
          ),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message === "host must be a string").toBe(true);
      expect(calls).toEqual([]);
    },
  );

  it("control: a string host outside the allowlist keeps today's outcome and message", async () => {
    const { fn, calls } = connectMustNotBeCalled();
    const injector = new ImapInjector({ connectImap: fn });

    const err = await expectVaultError(
      () =>
        injector.run(
          baseAction({ host: "unlisted.example.net" }),
          SECRET,
          basePolicy({ host_allowlist: ["imap.example.com"] }),
          undefined,
          undefined,
        ),
      ErrorCode.HOST_NOT_ALLOWED,
    );

    expect(err.message).toBe("Host not in secret allowlist: unlisted.example.net:993");
    expect(calls).toEqual([]);
  });
});

describe("ImapInjector — an IPv6 literal host is refused before the allowlist", () => {
  it.each(["::1", "[::1]", "[::1]:993", "2001:db8::1:993"])(
    "%s, listed as written: INVALID_INPUT in its fixed words, nothing connected, no lookup",
    async (host) => {
      vi.mocked(validateHostPort).mockClear();
      const { fn, calls } = connectMustNotBeCalled();
      const injector = new ImapInjector({ connectImap: fn });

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

describe("ImapInjector — read-only SELECT (EXAMINE) semantics", () => {
  it("search/fetch always select with readOnly:true, even when imap_read_only is false", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(
      baseAction({ operation: { kind: "search", unseen: true } }),
      SECRET,
      basePolicy({ imap_read_only: false }),
      undefined,
      undefined,
    );
    expect(client.selectCalls).toEqual([{ mailbox: "INBOX", readOnly: true }]);
  });

  it("fetch also selects with readOnly:true", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "envelope" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(client.selectCalls).toEqual([{ mailbox: "INBOX", readOnly: true }]);
  });

  it("a mutation (allowed, imap_read_only false) selects with readOnly:false (SELECT)", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(
      baseAction({ operation: { kind: "store", uids: [1], add_flags: ["\\Seen"] } }),
      SECRET,
      basePolicy({ imap_read_only: false }),
      undefined,
      undefined,
    );
    expect(client.selectCalls).toEqual([{ mailbox: "INBOX", readOnly: false }]);
  });

  it("an action without mailbox examines INBOX, the schema's default", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(
      baseAction({ mailbox: undefined }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(client.selectCalls).toEqual([{ mailbox: "INBOX", readOnly: true }]);
  });
});

describe("ImapInjector — host allowlist", () => {
  it("refuses a host outside the allowlist before connecting", async () => {
    const { fn, calls } = connectMustNotBeCalled();
    const injector = new ImapInjector({ connectImap: fn });

    await expect(
      injector.run(
        baseAction({ host: "unlisted.example.net" }),
        SECRET,
        basePolicy({ host_allowlist: ["imap.example.com"] }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
    expect(calls).toEqual([]);
  });

  it("an empty allowlist refuses every host before any socket (deny-by-default)", async () => {
    const { fn, calls } = connectMustNotBeCalled();
    const injector = new ImapInjector({ connectImap: fn });

    await expect(
      injector.run(baseAction(), SECRET, basePolicy({ host_allowlist: [] }), undefined, undefined),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
    expect(calls).toEqual([]);
  });

  it("a matching host is permitted", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(
      baseAction({ host: "127.0.0.1" }),
      SECRET,
      basePolicy({ host_allowlist: ["127.0.0.1"] }),
      undefined,
      undefined,
    );
    expect(client.selectCalls.length).toBe(1);
  });

  it("a live signal connects as before", async () => {
    const client = makeFakeClient();
    const { fn, opts } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(
      baseAction(),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
      new AbortController().signal,
    );
    expect(opts.length).toBe(1);
    expect(client.selectCalls.length).toBe(1);
  });

  it("an allowlisted private target is refused SSRF_BLOCKED before any socket", async () => {
    const { fn, calls } = connectMustNotBeCalled();
    const injector = new ImapInjector({ connectImap: fn });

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
    const { fn, opts } = connectReturning(makeFakeClient());
    const injector = new ImapInjector({ connectImap: fn });

    await expectVaultError(
      () =>
        injector.run(baseAction(), SECRET, basePolicy({}), undefined, undefined, controller.signal),
      ErrorCode.VAULT_LOCKED,
    );
    expect(opts.length).toBe(0);
  });

  it("a parsed action whose host embeds port 2525 hands the connector 2525", async () => {
    const { fn, opts } = connectReturning(makeFakeClient());
    const injector = new ImapInjector({ connectImap: fn });
    const action = imapActionSchema.parse({
      type: "imap",
      host: "127.0.0.1:2525",
      operation: { kind: "search", unseen: true },
    });

    await injector.run(
      action,
      SECRET,
      basePolicy({ host_allowlist: ["127.0.0.1:2525"] }),
      undefined,
      undefined,
    );
    expect(opts.map((o) => o.port)).toEqual([2525]);
  });

  it("a parsed action whose host embeds a port is refused quoting the host as sent", async () => {
    const { fn, calls } = connectMustNotBeCalled();
    const injector = new ImapInjector({ connectImap: fn });
    const action = imapActionSchema.parse({
      type: "imap",
      host: "imap.example.com:2525",
      operation: { kind: "search", unseen: true },
    });

    const err = await expectVaultError(
      () =>
        injector.run(
          action,
          SECRET,
          basePolicy({ host_allowlist: ["imap.example.com:143"] }),
          undefined,
          undefined,
        ),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toMatch(/: imap\.example\.com:2525$/);
    expect(calls).toEqual([]);
  });

  it("a parsed action's sent port wins over the port its host embeds", async () => {
    const { fn, opts } = connectReturning(makeFakeClient());
    const injector = new ImapInjector({ connectImap: fn });
    const action = imapActionSchema.parse({
      type: "imap",
      host: "127.0.0.1:2525",
      port: 143,
      operation: { kind: "search", unseen: true },
    });

    await injector.run(
      action,
      SECRET,
      basePolicy({ host_allowlist: ["127.0.0.1:143"] }),
      undefined,
      undefined,
    );
    expect(opts.map((o) => o.port)).toEqual([143]);
  });
});

const BARE_ENTRIES = [
  ["a bare host", "imap.example.test", "imap.example.test"],
  ["a bare address", "127.0.0.1", "127.0.0.1"],
  ["a *. pattern", "*.example.test", "imap.example.test"],
] as const;

describe("ImapInjector — a bare entry admits 993 alone", () => {
  beforeEach(() => {
    vi.mocked(validateHostPort).mockReset();
  });

  it.each(BARE_ENTRIES)(
    "993 sent or left to the default, and a host that embeds 993, through %s: connected at 993",
    async (_label, entry, host) => {
      const { fn, opts } = connectReturning(makeFakeClient());
      const injector = new ImapInjector({ connectImap: fn });
      for (const target of [{ host }, { host, port: 993 }, { host: `${host}:993` }]) {
        await injector.run(
          baseAction({ port: undefined, ...target }),
          SECRET,
          basePolicy({ host_allowlist: [entry] }),
          undefined,
          undefined,
        );
      }
      expect(opts.map((o) => o.port)).toStrictEqual([993, 993, 993]);
    },
  );

  it.each(
    BARE_ENTRIES.flatMap(([label, entry, host]) => [
      [label, "port 143 sent", entry, { host, port: 143 }, `${host}:143`] as const,
      [label, "a host that embeds 143", entry, { host: `${host}:143` }, `${host}:143`] as const,
    ]),
  )(
    "through %s, %s: HOST_NOT_ALLOWED in today's words, no connect, no lookup",
    async (_label, _form, entry, target, quoted) => {
      const { fn, calls } = connectMustNotBeCalled();
      const err = await expectVaultError(
        () =>
          new ImapInjector({ connectImap: fn }).run(
            baseAction({ port: undefined, ...target }),
            SECRET,
            basePolicy({ host_allowlist: [entry] }),
            undefined,
            undefined,
          ),
        ErrorCode.HOST_NOT_ALLOWED,
      );
      expect(err.message).toBe(`Host not in secret allowlist: ${quoted}`);
      expect(calls).toEqual([]);
      expect(vi.mocked(validateHostPort)).toHaveBeenCalledTimes(0);
    },
  );

  it("a host:port entry admits its port where a bare entry of the same host would not", async () => {
    const { fn, opts } = connectReturning(makeFakeClient());
    await new ImapInjector({ connectImap: fn }).run(
      baseAction({ host: "imap.example.test", port: 143 }),
      SECRET,
      basePolicy({ host_allowlist: ["imap.example.test", "imap.example.test:143"] }),
      undefined,
      undefined,
    );
    expect(opts.map((o) => o.port)).toStrictEqual([143]);
  });
});

describe("ImapInjector — fetched content sanitization", () => {
  it("redacts a credential planted in a fetched message body", async () => {
    const secretValue = "imapuser:s3cr3tpass";
    const messages: ImapMessage[] = [
      {
        uid: 1,
        flags: [],
        headers: "Subject: leak\r\n",
        text: "please use password: s3cr3tpass to log in",
      },
    ];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const { result } = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "full" } }),
      secretValue,
      basePolicy({}),
      undefined,
      undefined,
    );

    expect("messages" in result).toBe(true);
    const out = (result as { messages: ImapMessage[] }).messages;
    expectAbsent(out[0]?.text, PASSWORD_HALF, "the message text");
    expectAbsent(JSON.stringify(out), PASSWORD_HALF, "the messages");
    expect(out[0]?.text).toContain("[REDACTED]");
  });

  it("redacts a credential planted in the envelope subject and from/to addresses", async () => {
    const messages: ImapMessage[] = [
      {
        uid: 1,
        flags: [],
        envelope: {
          date: null,
          subject: "your password is s3cr3tpass",
          from: ["s3cr3tpass <attacker@example.com>"],
          to: ["ops+s3cr3tpass@example.com"],
        },
      },
    ];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const execution = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "envelope" } }),
      "imapuser:s3cr3tpass",
      basePolicy({}),
      undefined,
      undefined,
    );

    const out = (execution.result as { messages: ImapMessage[] }).messages;
    expectAbsent(JSON.stringify(out), PASSWORD_HALF);
    expect(out[0]?.envelope?.subject).toBe("your password is [REDACTED]");
    expect(out[0]?.envelope?.from).toEqual(["[REDACTED] <attacker@example.com>"]);
    expect(out[0]?.envelope?.to).toEqual(["ops+[REDACTED]@example.com"]);
    expect(out[0]?.envelope?.date).toBeNull();
    expect(execution.sanitized).toBe(true);
  });

  // The redaction is invisible in the wire result, so the execution
  // reports it and the engine stamps its success row from that.
  it("reports sanitized when a fetched message carried the credential", async () => {
    const messages: ImapMessage[] = [
      { uid: 1, flags: [], headers: "Subject: leak\r\n", text: "password: s3cr3tpass" },
    ];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const execution = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "full" } }),
      "imapuser:s3cr3tpass",
      basePolicy({}),
      undefined,
      undefined,
    );

    expect(execution.sanitized).toBe(true);
  });

  it("reports sanitized false when nothing was redacted", async () => {
    const messages: ImapMessage[] = [{ uid: 1, flags: [], text: "hello world" }];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const execution = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "text" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );

    expect(execution.sanitized).toBe(false);
  });

  it("reports sanitized false for an operation that returns no messages", async () => {
    const client = makeFakeClient({ searchUids: () => Promise.resolve([1, 2]) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const execution = await injector.run(
      baseAction({ operation: { kind: "search", unseen: true } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );

    expect(execution.sanitized).toBe(false);
  });

  it("redacts a username at the shared floor (MIN_REDACTABLE_FRAGMENT)", async () => {
    const messages: ImapMessage[] = [
      { uid: 1, flags: [], headers: "Subject: leak\r\n", text: "logged in as abc" },
    ];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const { result } = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "full" } }),
      "abc:s3cr3tpass",
      basePolicy({}),
      undefined,
      undefined,
    );

    const out = (result as { messages: ImapMessage[] }).messages;
    expectAbsent(out[0]?.text, FLOOR_USERNAME);
    expect(out[0]?.text).toContain("[REDACTED]");
  });

  it("leaves a 1-2 char username unredacted (would shred unrelated output)", async () => {
    const messages: ImapMessage[] = [
      { uid: 1, flags: [], headers: "Subject: leak\r\n", text: "logged in as ab" },
    ];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const { result } = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "full" } }),
      "ab:s3cr3tpass",
      basePolicy({}),
      undefined,
      undefined,
    );

    const out = (result as { messages: ImapMessage[] }).messages;
    expect(out[0]?.text).toBe("logged in as ab");
  });

  it("does not touch message content when no credential is present", async () => {
    const messages: ImapMessage[] = [{ uid: 1, flags: ["\\Seen"], text: "hello world" }];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const { result } = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "text" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    const out = (result as { messages: ImapMessage[] }).messages;
    expect(out[0]?.text).toBe("hello world");
  });
});

describe("buildImapAuditDetails names the host as sent and the port a dial uses", () => {
  const PROJECTION = { mailbox: "INBOX", operation: "search", uid_count: 0 };

  it.each([
    ["imap.example.com:2600", 2700, 2700],
    ["imap.example.com:2600", undefined, 2600],
    ["imap.example.com:2600", null, 2600],
    ["imap.example.com", undefined, 993],
  ])("host %s, port %s: %i beside the host whole", (host, port, named) => {
    const action = baseAction({ host, port });
    expect(buildImapAuditDetails(action, { affected: 0 })).toStrictEqual({
      host,
      port: named,
      ...PROJECTION,
    });
  });

  it.each([
    ["a bracketed host", "[::1]:993", undefined],
    ["an embedded port out of range", "imap.example.com:0", undefined],
    ["a sent port the test refuses", "imap.example.com", "993"],
  ])("%s: the host as sent and no port", (_label, host, port) => {
    const action = baseAction({ host, port });
    expect(buildImapAuditDetails(action, { affected: 0 })).toStrictEqual({ host, ...PROJECTION });
  });

  it("run() hands the engine a success projection that names the port it connected at", async () => {
    const ports: number[] = [];
    const injector = new ImapInjector({
      connectImap: (opts) => {
        ports.push(opts.port);
        return Promise.resolve(makeFakeClient({ searchUids: () => Promise.resolve([]) }));
      },
    });
    const { auditDetails } = await injector.run(
      baseAction({ host: "127.0.0.1:2600", port: undefined }),
      SECRET,
      basePolicy({ host_allowlist: ["127.0.0.1:2600"] }),
      undefined,
      undefined,
    );
    expect(ports).toStrictEqual([2600]);
    expect(auditDetails).toStrictEqual({ host: "127.0.0.1:2600", port: 2600, ...PROJECTION });
  });
});

describe("ImapInjector — audit details shape", () => {
  it("buildImapAuditDetails names host, port, mailbox, operation kind and uid_count from the result", () => {
    const action = baseAction({
      host: "imap.example.com",
      mailbox: "Work",
      operation: { kind: "search" },
    });
    expect(buildImapAuditDetails(action, { uids: [1, 2] })).toEqual({
      host: "imap.example.com",
      port: 993,
      mailbox: "Work",
      operation: "search",
      uid_count: 2,
    });
    expect(buildImapAuditDetails(action, { affected: 5 })).toEqual({
      host: "imap.example.com",
      port: 993,
      mailbox: "Work",
      operation: "search",
      uid_count: 5,
    });
  });

  it("buildImapAuditDetails carries auth_account when the action names an XOAUTH2 identity", () => {
    const action = baseAction({
      host: "imap.example.com",
      mailbox: "Work",
      account: "agent@example.com",
      operation: { kind: "search" },
    });
    expect(buildImapAuditDetails(action, { uids: [1] })).toEqual({
      host: "imap.example.com",
      port: 993,
      mailbox: "Work",
      operation: "search",
      uid_count: 1,
      auth_account: "agent@example.com",
    });
  });

  it.each(NON_STRING_HOSTS)(
    "buildImapAuditDetails carries no host key for a host that is %s",
    (_label, value) => {
      expect(
        buildImapAuditDetails(baseAction({ host: value, mailbox: "Work" }), { affected: 0 }),
      ).toStrictEqual({
        mailbox: "Work",
        operation: "search",
        uid_count: 0,
      });
    },
  );

  it("buildImapAuditDetails carries no operation key for an operation without a string kind", () => {
    const base = baseAction({ mailbox: "Work" });
    for (const operation of [undefined, null, "search", 5, [], {}, { kind: 5 }]) {
      const action = { ...base, operation } as unknown as ImapAction;
      expect(buildImapAuditDetails(action, { affected: 0 })).toStrictEqual({
        host: base.host,
        port: 993,
        mailbox: "Work",
        uid_count: 0,
      });
    }
  });

  it("reports uid_count 0 for a zero-affected mutating result", () => {
    const action = baseAction({ operation: { kind: "expunge" } });
    expect(buildImapAuditDetails(action, { affected: 0 })).toMatchObject({ uid_count: 0 });
  });

  it("buildImapAuditDetails names INBOX for an action without mailbox", () => {
    const details = buildImapAuditDetails(baseAction({ mailbox: undefined }), { uids: [1] });
    expect(details).toStrictEqual({
      host: "127.0.0.1",
      port: 993,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 1,
    });
    expect(Object.keys(details)).toEqual(["host", "port", "mailbox", "operation", "uid_count"]);
  });

  it("run() returns audit details reflecting the operation kind and mailbox", async () => {
    const client = makeFakeClient({ searchUids: () => Promise.resolve([7, 8, 9]) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const { auditDetails } = await injector.run(
      baseAction({ host: "127.0.0.1", mailbox: "INBOX", operation: { kind: "search" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(auditDetails).toEqual({
      host: "127.0.0.1",
      port: 993,
      mailbox: "INBOX",
      operation: "search",
      uid_count: 3,
    });
  });
});

describe("ImapInjector — auth arms", () => {
  it("uses XOAUTH2 when an oauth token is provided; the secret password never appears", async () => {
    const client = makeFakeClient();
    const { fn, opts } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const oauth: ImapOAuth = { accessToken: "tok-abc123", username: "oauth-user@example.com" };
    await injector.run(baseAction(), IGNORED_SECRET, basePolicy({}), undefined, oauth);

    expectAbsent(JSON.stringify(opts[0]?.auth), IGNORED_PASSWORD);
    expect(opts[0]?.auth).toEqual({
      kind: "xoauth2",
      username: "oauth-user@example.com",
      accessToken: OAUTH_TOKEN,
    });
  });

  it("uses the password arm from the secret value when no oauth token is provided", async () => {
    const client = makeFakeClient();
    const { fn, opts } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await injector.run(baseAction(), "imapuser:s3cr3t", basePolicy({}), undefined, undefined);

    expect(opts[0]?.auth).toEqual({
      kind: "password",
      username: "imapuser",
      password: ARM_PASSWORD,
    });
    expect(JSON.stringify(opts[0]?.auth).includes("accessToken")).toBe(false);
  });

  it("never leaks the oauth token in a thrown error", async () => {
    const fn: NonNullable<ImapInjectorDeps["connectImap"]> = () =>
      Promise.reject(
        new VaultError(
          ErrorCode.IMAP_OPERATION_FAILED,
          "IMAP operation 'connect' failed: tok-abc123 rejected",
        ),
      );
    const injector = new ImapInjector({ connectImap: fn });
    const oauth: ImapOAuth = { accessToken: "tok-abc123", username: "oauth-user@example.com" };

    const err = await expectVaultError(
      () => injector.run(baseAction(), "ignored:ignored", basePolicy({}), undefined, oauth),
      ErrorCode.IMAP_OPERATION_FAILED,
    );
    expectAbsent(err.message, OAUTH_TOKEN);
  });

  it("refuses a secret value without a colon separator", async () => {
    const { fn, calls } = connectMustNotBeCalled();
    const injector = new ImapInjector({ connectImap: fn });
    await expectVaultError(
      () => injector.run(baseAction(), "no-colon-here", basePolicy({}), undefined, undefined),
      ErrorCode.INVALID_INPUT,
    );
    expect(calls).toEqual([]);
  });
});

describe("ImapInjector — operation dispatch shapes", () => {
  it("search returns { uids }", async () => {
    const client = makeFakeClient({ searchUids: () => Promise.resolve([4, 5]) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });
    const { result } = await injector.run(
      baseAction({ operation: { kind: "search" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(result).toEqual({ type: "imap", operation: "search", uids: [4, 5] });
  });

  it("fetch returns { messages }", async () => {
    const messages: ImapMessage[] = [{ uid: 1, flags: [] }];
    const client = makeFakeClient({ fetch: () => Promise.resolve(messages) });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });
    const { result } = await injector.run(
      baseAction({ operation: { kind: "fetch", uids: [1], parts: "headers" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(result).toEqual({ type: "imap", operation: "fetch", messages });
  });

  it("store/move/copy/expunge return { affected }", async () => {
    const client = makeFakeClient();
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    const store = await injector.run(
      baseAction({ operation: { kind: "store", uids: [1, 2], add_flags: ["\\Seen"] } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(store.result).toEqual({ type: "imap", operation: "store", affected: 2 });

    const move = await injector.run(
      baseAction({ operation: { kind: "move", uids: [1], target_mailbox: "Archive" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(move.result).toEqual({ type: "imap", operation: "move", affected: 1 });

    const copy = await injector.run(
      baseAction({ operation: { kind: "copy", uids: [1, 2, 3], target_mailbox: "Archive" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(copy.result).toEqual({ type: "imap", operation: "copy", affected: 3 });

    const expunge = await injector.run(
      baseAction({ operation: { kind: "expunge" } }),
      SECRET,
      basePolicy({}),
      undefined,
      undefined,
    );
    expect(expunge.result).toEqual({ type: "imap", operation: "expunge", affected: 0 });
  });
});

describe("ImapInjector — logout", () => {
  it("logs out even when the operation throws", async () => {
    let loggedOut = false;
    const client = makeFakeClient({
      searchUids: () => Promise.reject(new VaultError(ErrorCode.IMAP_OPERATION_FAILED, "boom")),
      logout: () => {
        loggedOut = true;
        return Promise.resolve();
      },
    });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });

    await expectVaultError(
      () => injector.run(baseAction(), SECRET, basePolicy({}), undefined, undefined),
      ErrorCode.IMAP_OPERATION_FAILED,
    );
    expect(loggedOut).toBe(true);
  });

  it("logs out on a successful run", async () => {
    let loggedOut = false;
    const client = makeFakeClient({
      logout: () => {
        loggedOut = true;
        return Promise.resolve();
      },
    });
    const { fn } = connectReturning(client);
    const injector = new ImapInjector({ connectImap: fn });
    await injector.run(baseAction(), SECRET, basePolicy({}), undefined, undefined);
    expect(loggedOut).toBe(true);
  });
});

describe("ImapResult / ImapOperationFields (compile-time pins)", () => {
  it("pins the shared ImapResult wire shape (compile-time)", () => {
    // Compile-time pin against the shared import: the injector's exported
    // result type is shared's, never a local shadow.
    const result = {
      type: "imap",
      operation: "search",
      uids: [1, 2],
    } satisfies ImapResult;
    expect(result.operation).toBe("search");
  });

  it("rejects a two-field operation result (compile-time)", () => {
    // Compile-time pin: exactly one operation field per result.
    // @ts-expect-error uids and affected cannot coexist
    const bad: ImapOperationFields = { uids: [1], affected: 1 };
    expect(bad).toBeDefined();
  });
});

describe("executeImapAction (free function, default deps)", () => {
  it("enforces the read-only gate without reaching the network", async () => {
    await expect(
      executeImapAction(
        baseAction({ operation: { kind: "expunge" } }),
        SECRET,
        basePolicy({ imap_read_only: true }),
        undefined,
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.IMAP_MUTATION_NOT_ALLOWED });
  });
});
