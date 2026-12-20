import { describe, expect, it } from "vitest";
import type { UseSecretAction } from "@harpoc/shared";
import { imapActionSchema, smtpActionSchema } from "@harpoc/shared";
import { actionShapeRefusal, imapOperationRefusal } from "./action-shape.js";
import { BOOT } from "./__fixtures__/ssh-public-keys.js";

const CONTEXTS = [
  "http",
  "process",
  "mcp",
  "database",
  "git",
  "ssh",
  "smtp",
  "imap",
  "websocket",
  "sftp",
  "docker_registry",
] as const;

describe("actionShapeRefusal", () => {
  it("passes an action of each context", () => {
    for (const type of CONTEXTS) {
      const action =
        type === "smtp" ? { type, from: "a@example.org", to: ["b@example.org"] } : { type };
      expect(actionShapeRefusal(action)).toBeUndefined();
    }
  });

  it("passes an action with keys it does not know, and one on a null-prototype object", () => {
    expect(actionShapeRefusal({ type: "http", url: 5, unknown: true })).toBeUndefined();
    const bare = Object.assign(Object.create(null) as object, { type: "imap" });
    expect(actionShapeRefusal(bare)).toBeUndefined();
  });

  it("refuses an action that is no object", () => {
    const actions = [null, undefined, 5, "http", true, [], [{ type: "http" }], () => "http"];
    for (const action of actions) {
      expect(actionShapeRefusal(action)).toBe("action must be an object");
    }
  });

  it("refuses a type that names no context, with its text", () => {
    for (const type of ["ftp", "constructor", "__proto__", "toString", "HTTP", ""]) {
      expect(actionShapeRefusal({ type })).toBe(`Unsupported action type: ${type}`);
    }
  });

  it("refuses a type that is no string, with its JavaScript type", () => {
    const cases: [unknown, string][] = [
      [7, "number"],
      [null, "object"],
      [["http"], "object"],
      [true, "boolean"],
      [Symbol("http"), "symbol"],
    ];
    for (const [type, rendered] of cases) {
      expect(actionShapeRefusal({ type })).toBe(`Unsupported action type: ${rendered}`);
    }
    expect(actionShapeRefusal({})).toBe("Unsupported action type: undefined");
  });
});

describe("actionShapeRefusal — the ssh bootstrap's shape", () => {
  const OPERATION = 'ssh operation must be "bootstrap"';
  const ALONE =
    "an ssh bootstrap takes type, operation, host, user, port, public_key and sudoers alone";
  const NAMES =
    "an ssh bootstrap's host and user must be names of letters, digits, '.', '_' and '-'";
  const PORT = "an ssh bootstrap's port must be an integer from 1 to 65535";
  const KEY = "an ssh bootstrap's public_key must be a string of at most 4096 characters";
  const SUDOERS = "an ssh bootstrap's sudoers must be a boolean";

  it("passes an ssh action without operation, whatever else it carries", () => {
    const actions = [
      { type: "ssh" },
      { type: "ssh", host: "h1.example", user: "ubuntu", command: "id", timeout_ms: 5 },
      { type: "ssh", operation: undefined, host: "-h", user: 7, command: "id", public_key: 5 },
      { type: "ssh", port: "22", sudoers: "yes", public_key: "k".repeat(4097), extra: true },
    ];
    for (const action of actions) expect(actionShapeRefusal(action)).toBeUndefined();
  });

  it.each<[string, unknown, string]>([
    [
      "an operation other than bootstrap",
      { type: "ssh", operation: "copy", host: "h", user: "u", command: "id" },
      OPERATION,
    ],
    ["an operation of null", { ...BOOT, operation: null }, OPERATION],
    ["an operation that is an object", { ...BOOT, operation: { kind: "bootstrap" } }, OPERATION],
    ["an operation that is an array", { ...BOOT, operation: ["bootstrap"] }, OPERATION],
    [
      "an operation that is a String object",
      { ...BOOT, operation: Object("bootstrap") as unknown },
      OPERATION,
    ],
    ["a command beside the operation", { ...BOOT, command: "id" }, ALONE],
    ["a timeout_ms beside the operation", { ...BOOT, timeout_ms: 5 }, ALONE],
    ["a dash-led host", { ...BOOT, host: "-h" }, NAMES],
    ["a host of 256 characters", { ...BOOT, host: "h".repeat(256) }, NAMES],
    ["a user that is a number", { ...BOOT, user: 7 }, NAMES],
    ["port 0", { ...BOOT, port: 0 }, PORT],
    ["port 65536", { ...BOOT, port: 65_536 }, PORT],
    ["port 22.5", { ...BOOT, port: 22.5 }, PORT],
    ['port "22"', { ...BOOT, port: "22" }, PORT],
    ["port null", { ...BOOT, port: null }, PORT],
    ["a public_key that is a number", { ...BOOT, public_key: 5 }, KEY],
    ["a public_key of 4097 characters", { ...BOOT, public_key: "k".repeat(4097) }, KEY],
    ['sudoers "yes"', { ...BOOT, sudoers: "yes" }, SUDOERS],
  ])("refuses a malformed bootstrap, each with its fixed text — %s", (_label, action, text) => {
    expect(actionShapeRefusal(action)).toBe(text);
  });

  it.each<[string, Record<string, unknown>]>([
    ["port 1", { port: 1 }],
    ["port 65535", { port: 65_535 }],
    ["a public_key of 4096 characters", { public_key: "k".repeat(4096) }],
  ])("passes a bootstrap at the edge of each bound — %s", (_label, fields) => {
    expect(actionShapeRefusal({ ...BOOT, ...fields })).toBeUndefined();
  });

  it("passes a well-formed bootstrap", () => {
    expect(actionShapeRefusal(BOOT)).toBeUndefined();
    expect(
      actionShapeRefusal({ ...BOOT, port: 2222, sudoers: false, command: undefined }),
    ).toBeUndefined();
    const bare = Object.assign(Object.create(null) as object, BOOT);
    expect(actionShapeRefusal(bare)).toBeUndefined();
  });
});

describe("actionShapeRefusal — the sftp render's shape", () => {
  const FORBIDDEN = "an sftp render takes no host, user, port, remote_path or local_path";
  const ENTRY_NAME =
    "an sftp render's entry must be a name of letters, digits, '_' and '-' of at most 255 characters";
  const RENDER = { type: "sftp", operation: "render", entry: "env" };

  it("passes the three file operations and any other operation, whatever else they carry", () => {
    const transfer = { type: "sftp", host: "h1.example", user: "deploy", remote_path: "/srv/a" };
    const actions = [
      { ...transfer, operation: "upload", local_path: "/tmp/a", entry: "a b" },
      { ...transfer, operation: "download", local_path: "/tmp/a", entry: 5 },
      { ...transfer, operation: "list", entry: "env" },
      { ...transfer, operation: "bootstrap", entry: "" },
      { type: "sftp", entry: "a/b" },
    ];
    for (const action of actions) expect(actionShapeRefusal(action)).toBeUndefined();
  });

  it("passes a well-formed render, with and without timeout_ms, and with a forbidden key set to undefined", () => {
    expect(actionShapeRefusal(RENDER)).toBeUndefined();
    expect(actionShapeRefusal({ ...RENDER, timeout_ms: 5000 })).toBeUndefined();
    expect(
      actionShapeRefusal({
        ...RENDER,
        host: undefined,
        user: undefined,
        port: undefined,
        remote_path: undefined,
        local_path: undefined,
      }),
    ).toBeUndefined();
    expect(actionShapeRefusal({ ...RENDER, entry: "e".repeat(255) })).toBeUndefined();
  });

  it.each<[string, unknown]>([
    ["host", "h1.example"],
    ["user", "deploy"],
    ["port", 22],
    ["remote_path", "/srv/app/.env"],
    ["local_path", "/tmp/a"],
    ["host", null],
    ["port", 0],
  ])("refuses a render that carries %s (%s)", (key, value) => {
    expect(actionShapeRefusal({ ...RENDER, [key]: value })).toBe(FORBIDDEN);
  });

  it.each<[string, Record<string, unknown>]>([
    ["absent", { type: "sftp", operation: "render" }],
    ["a number", { ...RENDER, entry: 5 }],
    ["empty", { ...RENDER, entry: "" }],
    ["with a blank", { ...RENDER, entry: "a b" }],
    ["with a slash", { ...RENDER, entry: "a/b" }],
    ["of 256 characters", { ...RENDER, entry: "e".repeat(256) }],
  ])("refuses a render whose entry is no name — %s", (_label, action) => {
    expect(actionShapeRefusal(action)).toBe(ENTRY_NAME);
  });

  it("judges the forbidden keys before the entry", () => {
    expect(actionShapeRefusal({ type: "sftp", operation: "render", host: "h" })).toBe(FORBIDDEN);
  });

  it("leaves timeout_ms to the timeout guard", () => {
    expect(actionShapeRefusal({ ...RENDER, timeout_ms: -1 })).toBeUndefined();
    expect(actionShapeRefusal({ ...RENDER, timeout_ms: "5" })).toBeUndefined();
  });
});

describe("actionShapeRefusal — the mail fields", () => {
  const RECIPIENTS = "smtp to, cc and bcc must be arrays of strings";
  const FROM = "smtp from must be a string";
  const ACCOUNT = "imap account must be a string";
  const SMTP = { type: "smtp", from: "a@example.org", to: ["b@example.org"] };
  const NO_STRING_ARRAYS = ["a@example.org", 5, null, {}, [5], ["a@example.org", 5], [null]];
  const NO_STRINGS = [5, null, true, {}, ["a@example.org"]];

  it.each(["to", "cc", "bcc"])(
    "refuses an smtp %s that is present and no array of strings",
    (field) => {
      for (const value of NO_STRING_ARRAYS) {
        expect(actionShapeRefusal({ ...SMTP, [field]: value })).toBe(RECIPIENTS);
      }
    },
  );

  it.each(["cc", "bcc"])("passes an smtp %s that is an array of strings, or absent", (field) => {
    expect(actionShapeRefusal({ ...SMTP, [field]: ["a@example.org"] })).toBeUndefined();
    expect(actionShapeRefusal({ ...SMTP, [field]: [] })).toBeUndefined();
    expect(actionShapeRefusal({ ...SMTP, [field]: undefined })).toBeUndefined();
    expect(actionShapeRefusal(SMTP)).toBeUndefined();
  });

  it("passes an smtp to that is an array of one string or more", () => {
    expect(actionShapeRefusal({ ...SMTP, to: ["a@example.org"] })).toBeUndefined();
    expect(actionShapeRefusal({ ...SMTP, to: ["a@example.org", "b@example.org"] })).toBeUndefined();
  });

  it("refuses an smtp from that is no string, an absent one included", () => {
    expect(actionShapeRefusal({ type: "smtp", to: ["a@example.org"] })).toBe(FROM);
    for (const from of [undefined, ...NO_STRINGS]) {
      expect(actionShapeRefusal({ type: "smtp", from, to: ["a@example.org"] })).toBe(FROM);
    }
  });

  it("passes an smtp from that is a string", () => {
    expect(
      actionShapeRefusal({ type: "smtp", from: "a@example.org", to: ["b@example.org"] }),
    ).toBeUndefined();
  });

  it("refuses an imap account that is present and no string", () => {
    for (const account of NO_STRINGS) {
      expect(actionShapeRefusal({ type: "imap", account })).toBe(ACCOUNT);
    }
  });

  it("passes an imap account that is a string, or absent", () => {
    expect(actionShapeRefusal({ type: "imap", account: "a@example.org" })).toBeUndefined();
    expect(actionShapeRefusal({ type: "imap", account: undefined })).toBeUndefined();
    expect(actionShapeRefusal({ type: "imap" })).toBeUndefined();
  });
});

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

describe("actionShapeRefusal — the mail door's recipients, leg, mailbox and port", () => {
  const SMTP = { type: "smtp", from: "a@example.org", to: ["b@example.org"] };
  const IMAP = { type: "imap" };

  it("refuses an smtp to that is absent or empty, in its words", () => {
    expect(actionShapeRefusal({ type: "smtp", from: "a@example.org" })).toBe(TO_EMPTY);
    expect(actionShapeRefusal({ ...SMTP, to: undefined })).toBe(TO_EMPTY);
    expect(actionShapeRefusal({ ...SMTP, to: [] })).toBe(TO_EMPTY);
    expect(actionShapeRefusal({ ...SMTP, to: [], cc: ["c@example.org"] })).toBe(TO_EMPTY);
  });

  it("an smtp to that is no array keeps the recipients' words", () => {
    expect(actionShapeRefusal({ ...SMTP, to: "b@example.org" })).toBe(
      "smtp to, cc and bcc must be arrays of strings",
    );
  });

  it.each<[string, unknown]>([
    ['"plain"', "plain"],
    ['"TLS"', "TLS"],
    ["an empty string", ""],
    ["a number", 5],
    ["null", null],
    ["an array holding tls", ["tls"]],
  ])("refuses an smtp security that is %s, in its words", (_label, security) => {
    expect(actionShapeRefusal({ ...SMTP, security })).toBe(SECURITY);
  });

  it("passes an smtp security of tls or starttls, or absent", () => {
    expect(actionShapeRefusal({ ...SMTP, security: "tls" })).toBeUndefined();
    expect(actionShapeRefusal({ ...SMTP, security: "starttls" })).toBeUndefined();
    expect(actionShapeRefusal({ ...SMTP, security: undefined })).toBeUndefined();
  });

  it.each<[string, unknown]>([
    ["an empty string", ""],
    ["a string of 256 characters", "m".repeat(256)],
    ["a number", 5],
    ["null", null],
    ["an object", {}],
    ["an array holding INBOX", ["INBOX"]],
  ])("refuses an imap mailbox that is %s, in its words", (_label, mailbox) => {
    expect(actionShapeRefusal({ ...IMAP, mailbox })).toBe(MAILBOX);
  });

  it("passes an imap mailbox of 1 to 255 characters, or absent", () => {
    expect(actionShapeRefusal({ ...IMAP, mailbox: "a" })).toBeUndefined();
    expect(actionShapeRefusal({ ...IMAP, mailbox: "INBOX" })).toBeUndefined();
    expect(actionShapeRefusal({ ...IMAP, mailbox: "m".repeat(255) })).toBeUndefined();
    expect(actionShapeRefusal({ ...IMAP, mailbox: undefined })).toBeUndefined();
  });

  it.each(
    (["smtp", "imap"] as const).flatMap((type) =>
      REFUSED_PORTS.map(([label, port]) => [type, label, port] as const),
    ),
  )("refuses an %s port that is %s, in the port's words", (type, _label, port) => {
    expect(actionShapeRefusal({ ...(type === "smtp" ? SMTP : IMAP), port })).toBe(PORT);
  });

  it.each(
    (["smtp", "imap"] as const).flatMap((type) =>
      (
        [
          ["absent", undefined],
          ["null", null],
          ["1", 1],
          ["65535", 65_535],
        ] as const
      ).map(([label, port]) => [type, label, port] as const),
    ),
  )("passes an %s port that is %s", (type, _label, port) => {
    expect(actionShapeRefusal({ ...(type === "smtp" ? SMTP : IMAP), port })).toBeUndefined();
  });
});

function imap(operation?: unknown): UseSecretAction {
  return {
    type: "imap",
    ...(operation === undefined ? {} : { operation }),
  } as unknown as UseSecretAction;
}

const HUNDRED_UIDS = Array.from({ length: 100 }, (_, i) => i + 1);

const WELL_FORMED_OPERATIONS: readonly Record<string, unknown>[] = [
  { kind: "search" },
  {
    kind: "search",
    unseen: false,
    since: "2026-08-01",
    from: "f".repeat(320),
    subject: "s".repeat(998),
    text: "t".repeat(1024),
  },
  { kind: "fetch", uids: [1], parts: "envelope" },
  { kind: "fetch", uids: HUNDRED_UIDS, parts: "full" },
  { kind: "store", uids: [1] },
  {
    kind: "store",
    uids: [1],
    add_flags: ["\\Seen", "\\Flagged"],
    remove_flags: ["\\Answered", "\\Deleted"],
  },
  { kind: "move", uids: [1], target_mailbox: "Archive" },
  { kind: "copy", uids: [1], target_mailbox: "a".repeat(255) },
  { kind: "expunge" },
];

describe("imapOperationRefusal", () => {
  const REFUSAL = "imap operation must be an object with a supported kind";

  it("does not judge an action of another context", () => {
    for (const type of CONTEXTS.filter((context) => context !== "imap")) {
      expect(imapOperationRefusal({ type } as unknown as UseSecretAction)).toBeUndefined();
    }
  });

  it("passes a well-formed operation of each of the six kinds", () => {
    for (const operation of WELL_FORMED_OPERATIONS) {
      expect(imapOperationRefusal(imap(operation))).toBeUndefined();
    }
  });

  it("refuses an operation that is no object with one of the six kinds", () => {
    const operations = [
      undefined,
      null,
      "search",
      5,
      [],
      ["search"],
      {},
      { kind: 5 },
      { kind: "delete" },
      { kind: "__proto__" },
      { kind: "constructor" },
      { kind: "SEARCH" },
    ];
    for (const operation of operations) {
      expect(imapOperationRefusal(imap(operation))).toBe(REFUSAL);
    }
  });
});

const UIDS = "imap operation uids must be an array of 1 to 100 positive integers";
const PARTS = "imap operation parts must be envelope, headers, text or full";
const FLAGS =
  "imap operation add_flags and remove_flags must be arrays of \\Seen, \\Flagged, \\Answered and \\Deleted";
const TARGET = "imap operation target_mailbox must be a string of 1 to 255 characters";
const UNSEEN = "imap operation unseen must be a boolean";
const SINCE = "imap operation since must be a date written YYYY-MM-DD";
const FROM_FIELD = "imap operation from must be a string of 1 to 320 characters";
const SUBJECT = "imap operation subject must be a string of 1 to 998 characters";
const TEXT = "imap operation text must be a string of 1 to 1024 characters";

const REFUSED_OPERATIONS: ReadonlyArray<readonly [string, Record<string, unknown>, string]> = [
  ["a search whose unseen is a string", { kind: "search", unseen: "yes" }, UNSEEN],
  ["a search whose unseen is 1", { kind: "search", unseen: 1 }, UNSEEN],
  ["a search whose since is a date Date reads", { kind: "search", since: "1 Aug 2026" }, SINCE],
  ["a search whose since is no day", { kind: "search", since: "2026-02-30" }, SINCE],
  ["a search whose since is a number", { kind: "search", since: 20_260_801 }, SINCE],
  ["a search whose from is empty", { kind: "search", from: "" }, FROM_FIELD],
  ["a search whose from has 321 characters", { kind: "search", from: "f".repeat(321) }, FROM_FIELD],
  ["a search whose subject is empty", { kind: "search", subject: "" }, SUBJECT],
  [
    "a search whose subject has 999 characters",
    { kind: "search", subject: "s".repeat(999) },
    SUBJECT,
  ],
  ["a search whose text has 1025 characters", { kind: "search", text: "t".repeat(1025) }, TEXT],
  ["a search whose text is a number", { kind: "search", text: 5 }, TEXT],
  ["a fetch without uids", { kind: "fetch", parts: "envelope" }, UIDS],
  ["a fetch with no uid", { kind: "fetch", uids: [], parts: "envelope" }, UIDS],
  [
    "a fetch with 101 uids",
    { kind: "fetch", uids: [...HUNDRED_UIDS, 101], parts: "envelope" },
    UIDS,
  ],
  ["a fetch with a uid of 0", { kind: "fetch", uids: [0], parts: "envelope" }, UIDS],
  ["a fetch with a uid of -42", { kind: "fetch", uids: [-42], parts: "envelope" }, UIDS],
  ["a fetch with a uid of 1.5", { kind: "fetch", uids: [1.5], parts: "envelope" }, UIDS],
  ["a fetch whose uids are a string", { kind: "fetch", uids: "1", parts: "envelope" }, UIDS],
  ["a fetch without parts", { kind: "fetch", uids: [1] }, PARTS],
  ["a fetch whose parts are unknown", { kind: "fetch", uids: [1], parts: "body" }, PARTS],
  ["a store without uids", { kind: "store", add_flags: ["\\Seen"] }, UIDS],
  ["a store adding \\Draft", { kind: "store", uids: [1], add_flags: ["\\Draft"] }, FLAGS],
  ["a store removing a keyword", { kind: "store", uids: [1], remove_flags: ["custom"] }, FLAGS],
  [
    "a store whose add_flags are a string",
    { kind: "store", uids: [1], add_flags: "\\Seen" },
    FLAGS,
  ],
  ["a move without target_mailbox", { kind: "move", uids: [1] }, TARGET],
  ["a move whose target_mailbox is empty", { kind: "move", uids: [1], target_mailbox: "" }, TARGET],
  [
    "a copy whose target_mailbox has 256 characters",
    { kind: "copy", uids: [1], target_mailbox: "a".repeat(256) },
    TARGET,
  ],
  [
    "a copy whose target_mailbox is a number",
    { kind: "copy", uids: [1], target_mailbox: 5 },
    TARGET,
  ],
];

describe("imapOperationRefusal — each field of the operation's kind by its schema's rule", () => {
  it.each(REFUSED_OPERATIONS)("refuses %s, in its field's words", (_label, operation, text) => {
    expect(imapOperationRefusal(imap(operation))).toBe(text);
  });

  it("judges the fields in the schema's order: the first refused field's words", () => {
    expect(imapOperationRefusal(imap({ kind: "fetch", uids: [], parts: "body" }))).toBe(UIDS);
    expect(imapOperationRefusal(imap({ kind: "store", add_flags: ["\\Draft"] }))).toBe(UIDS);
  });

  it("keys the operation's kind does not know stay admitted: the schema refuses them, the door reads none", () => {
    const operations = [
      { kind: "search", extra: true },
      { kind: "expunge", uids: "not judged" },
      { kind: "fetch", uids: [1], parts: "envelope", target_mailbox: 5 },
    ];
    for (const operation of operations) {
      expect(imapOperationRefusal(imap(operation))).toBeUndefined();
      expect(
        imapActionSchema.safeParse({ type: "imap", host: "imap.example.com", operation }).success,
      ).toBe(false);
    }
  });
});

const SMTP_SEND = {
  type: "smtp",
  host: "smtp.example.com",
  from: "a@example.org",
  to: ["b@example.org"],
  subject: "s",
  text: "t",
};
const IMAP_SEARCH = { type: "imap", host: "imap.example.com", operation: { kind: "search" } };

const PORT_CASES: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
  ...REFUSED_PORTS.map(([label, port]) => [`a port that is ${label}`, { port }] as const),
  ["a port of 1", { port: 1 }],
  ["a port of 65535", { port: 65_535 }],
];

const SMTP_CASES: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
  ["the control", {}],
  ["to absent", { to: undefined }],
  ["to empty", { to: [] }],
  ["to empty beside a cc", { to: [], cc: ["c@example.org"] }],
  ["to a string", { to: "b@example.org" }],
  ["cc empty", { cc: [] }],
  ["bcc a number", { bcc: 5 }],
  ["from absent", { from: undefined }],
  ["security plain", { security: "plain" }],
  ["security null", { security: null }],
  ["security tls", { security: "tls" }],
  ["security starttls", { security: "starttls" }],
  ...PORT_CASES,
];

const IMAP_CASES: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
  ["the control", {}],
  ["mailbox empty", { mailbox: "" }],
  ["mailbox of 256 characters", { mailbox: "m".repeat(256) }],
  ["mailbox a number", { mailbox: 5 }],
  ["mailbox null", { mailbox: null }],
  ["mailbox INBOX", { mailbox: "INBOX" }],
  ["mailbox of 255 characters", { mailbox: "m".repeat(255) }],
  ["account a number", { account: 5 }],
  ["account an address", { account: "a@example.org" }],
  ...PORT_CASES,
  ...WELL_FORMED_OPERATIONS.map(
    (operation) =>
      [`the operation ${JSON.stringify(operation).slice(0, 40)}`, { operation }] as const,
  ),
  ...REFUSED_OPERATIONS.map(([label, operation]) => [label, { operation }] as const),
  ["no operation", { operation: undefined }],
  ["an operation of an unknown kind", { operation: { kind: "delete" } }],
];

describe("the mail door against the schema", () => {
  it.each(SMTP_CASES)(
    "smtp, %s: the door refuses what the schema refuses and admits what it admits",
    (_label, fields) => {
      const action = { ...SMTP_SEND, ...fields };
      expect(actionShapeRefusal(action) === undefined).toBe(
        smtpActionSchema.safeParse(action).success,
      );
    },
  );

  it.each(IMAP_CASES)(
    "imap, %s: the door and the operation's guard refuse what the schema refuses and admit what it admits",
    (_label, fields) => {
      const action = { ...IMAP_SEARCH, ...fields };
      const refusal =
        actionShapeRefusal(action) ?? imapOperationRefusal(action as unknown as UseSecretAction);
      expect(refusal === undefined).toBe(imapActionSchema.safeParse(action).success);
    },
  );

  it("a null port is not sent: the door admits it where the schema refuses it", () => {
    for (const action of [
      { ...SMTP_SEND, port: null },
      { ...IMAP_SEARCH, port: null },
    ]) {
      expect(actionShapeRefusal(action)).toBeUndefined();
    }
    expect(smtpActionSchema.safeParse({ ...SMTP_SEND, port: null }).success).toBe(false);
    expect(imapActionSchema.safeParse({ ...IMAP_SEARCH, port: null }).success).toBe(false);
  });
});
