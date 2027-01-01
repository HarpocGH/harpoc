import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from "vitest";

const { mockEngine } = vi.hoisted(() => ({
  mockEngine: {
    queryAudit: vi.fn().mockReturnValue([]),
    countAudit: vi.fn().mockReturnValue({ total: 0, by_event: [] }),
    getAuditChainTail: vi.fn(),
    verifyAuditChain: vi.fn(),
    verifyToken: vi.fn(),
    auditGovernanceRefusal: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock("../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, writeFileSync: vi.fn(actual.writeFileSync) };
});

import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { loadUnlockedEngine } from "../utils/vault-loader.js";
import { registerAuditCommand } from "./audit.js";
import { buildCli, spyCli, tokenFixture, type CliSpies } from "../__fixtures__/cli-harness.js";
import { ESCAPED_CLASS } from "../__fixtures__/escaped-class.js";

const run = buildCli(registerAuditCommand, ["audit"]);

const SECRET_ID = "0190c9d2-7b4a-7c3e-8f12-3456789abcde";
const NODE_TEXT = "node-own-text-7c2e";
const MARKER = "zq-foreign-text-marker";

function codedError(code: string): NodeJS.ErrnoException {
  const err: NodeJS.ErrnoException = new Error(`${code}: ${NODE_TEXT}`);
  err.code = code;
  return err;
}

describe("audit --since validation", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("rejects an unparseable --since instead of silently returning the full list", async () => {
    await expect(run(["--since", "banana", "--json"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--since must be a valid date"),
    );
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it("passes a valid --since to the engine as an epoch timestamp", async () => {
    await run(["--since", "2026-07-01", "--json"]);
    expect(mockEngine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ since: new Date("2026-07-01").getTime() }),
      undefined,
      undefined,
    );
  });

  it("omits since entirely when --since is not given", async () => {
    await run(["--json"]);
    expect(mockEngine.queryAudit).toHaveBeenCalledWith(
      expect.objectContaining({ since: undefined }),
      undefined,
      undefined,
    );
  });

  it("refuses a non-decimal --limit as an INVALID_INPUT envelope under --json", async () => {
    await expect(run(["--limit", "0x10", "--json"])).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: "--limit must be a positive number",
    });
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it("--limit is parsed before the vault opens: a typo on a locked vault reports INVALID_INPUT", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(
      new VaultError(ErrorCode.VAULT_LOCKED, "Vault is locked"),
    );
    try {
      await expect(run(["--limit", "5abc", "--json"])).rejects.toThrow("process.exit");
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message: "--limit must be a positive number",
      });
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    } finally {
      vi.mocked(loadUnlockedEngine).mockReset();
      vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
    }
  });

  it.each([
    [
      "under --json, as the envelope",
      ["--json"],
      '{"error":"INVALID_INPUT","message":"--limit must be at most 9007199254740991"}',
    ],
    [
      "without --json, as the Error: line",
      [],
      "Error: [INVALID_INPUT] --limit must be at most 9007199254740991",
    ],
  ])(
    "refuses --limit 9007199254740992, past Number.MAX_SAFE_INTEGER, before the vault opens, %s",
    async (_form, extra, printed) => {
      await expect(run(["--limit", "9007199254740992", ...extra])).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(spies.errorSpy.mock.calls).toEqual([[printed]]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
    },
  );

  it("passes --limit 9007199254740991, Number.MAX_SAFE_INTEGER, on to the engine's query", async () => {
    await run(["--limit", "9007199254740991", "--json"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.queryAudit.mock.calls).toEqual([
      [expect.objectContaining({ limit: 9007199254740991 }), undefined, undefined],
    ]);
  });

  it("an invalid --since is refused as an INVALID_INPUT envelope under --json", async () => {
    await expect(run(["--since", "bogus", "--json"])).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: "--since must be a valid date (e.g. 2026-07-01 or 2026-07-01T12:00:00Z)",
    });
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it("refuses an empty --since instead of treating it as no filter", async () => {
    await expect(run(["--since", "", "--json"])).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: "--since must be a valid date (e.g. 2026-07-01 or 2026-07-01T12:00:00Z)",
    });
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
  });
});

// getting-started documents `audit --secret <id>`.
describe("audit --secret", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("--secret reaches queryAudit as secretId, the other filters at their defaults", async () => {
    await run(["--secret", SECRET_ID, "--json"]);
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(1);
    expect(mockEngine.queryAudit).toHaveBeenCalledWith(
      {
        secretId: SECRET_ID,
        eventType: undefined,
        excludeEventType: undefined,
        since: undefined,
        limit: 50,
      },
      undefined,
      undefined,
    );
  });
});

describe("audit --exclude-event", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("--exclude-event reaches queryAudit as excludeEventType, the trusted path passing no caller", async () => {
    await run(["--exclude-event", "vault.read", "--json"]);
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(1);
    expect(mockEngine.queryAudit.mock.calls).toEqual([
      [
        {
          secretId: undefined,
          eventType: undefined,
          excludeEventType: "vault.read",
          since: undefined,
          limit: 50,
        },
        undefined,
        undefined,
      ],
    ]);
  });
});

describe("audit --until, --principal and --failed", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  const FILTERS = {
    secretId: undefined,
    eventType: undefined,
    excludeEventType: undefined,
    since: undefined,
    until: new Date("2026-07-01").getTime(),
    principalType: "agent",
    principalId: "x",
    success: false,
  };

  it("reach queryAudit as until, principalType and principalId, and success false", async () => {
    await run(["--until", "2026-07-01", "--principal", "agent:x", "--failed", "--json"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.queryAudit.mock.calls).toEqual([
      [{ ...FILTERS, limit: 50 }, undefined, undefined],
    ]);
  });

  it("reach countAudit under --count, with no limit", async () => {
    await run(["--count", "--until", "2026-07-01", "--principal", "agent:x", "--failed"]);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.countAudit.mock.calls).toEqual([[FILTERS, undefined, undefined]]);
    expect(Object.keys(mockEngine.countAudit.mock.calls[0]?.[0] as object)).not.toContain("limit");
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it("an id that holds a colon is the id after the first one", async () => {
    await run(["--principal", "user:ops:night", "--json"]);
    expect(mockEngine.queryAudit.mock.calls[0]?.[0]).toMatchObject({
      principalType: "user",
      principalId: "ops:night",
    });
  });
});

describe("audit --since and --until at the epoch", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  const EPOCH = "1970-01-01T00:00:00Z";

  it("--until 1970-01-01T00:00:00Z hands the engine 0, to the listing and to the count", async () => {
    await expect(run(["--until", EPOCH, "--json"])).resolves.toBeUndefined();
    await expect(run(["--count", "--until", EPOCH, "--json"])).resolves.toBeUndefined();

    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.queryAudit.mock.calls).toEqual([
      [{ until: 0, limit: 50 }, undefined, undefined],
    ]);
    expect(mockEngine.countAudit.mock.calls).toEqual([[{ until: 0 }, undefined, undefined]]);
  });

  it("--since and --until both at 1970-01-01T00:00:00Z hand the engine 0 for both", async () => {
    await expect(run(["--since", EPOCH, "--until", EPOCH, "--json"])).resolves.toBeUndefined();

    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.queryAudit.mock.calls).toEqual([
      [{ since: 0, until: 0, limit: 50 }, undefined, undefined],
    ]);
  });
});

/** A table line's cells: printTable pads every cell, so two or more spaces separate them. */
const tableCells = (line: string): string[] => line.trim().split(/\s{2,}/);

/** The Detail column's cell of each printed row: the last column, from the header's offset on. */
function detailCells(stdout: string): string[] {
  const [header = "", , ...rows] = stdout.split("\n");
  const start = header.indexOf("Detail");
  expect(start).toBeGreaterThan(-1);
  return rows.map((row) => row.slice(start).trimEnd());
}

/**
 * The pairs a reader takes from a Detail cell: the key up to `=`, then a value that opens with `"`
 * read as one JSON string, any other up to the next space.
 */
function pairsOf(cell: string): [string, unknown][] {
  const pairs: [string, unknown][] = [];
  let at = 0;
  while (at < cell.length) {
    const eq = cell.indexOf("=", at);
    expect(eq).toBeGreaterThan(-1);
    let end = eq + 1;
    let value: unknown;
    if (cell[end] === '"') {
      end += 1;
      while (end < cell.length && cell[end] !== '"') end += cell[end] === "\\" ? 2 : 1;
      end += 1;
      value = JSON.parse(cell.slice(eq + 1, end));
    } else {
      end = cell.indexOf(" ", end);
      if (end === -1) end = cell.length;
      value = cell.slice(eq + 1, end);
    }
    pairs.push([cell.slice(at, eq), value]);
    at = end + 1;
  }
  return pairs;
}

const ESCAPED_TEXT = "a\u001b[31mb\u202ec\nd";

/**
 * Code points of every class `escapeForTerminal` escapes: the C0 and C1 controls, format
 * characters, the line and paragraph separators, space separators but the space, private-use and
 * unassigned code points, default-ignorable code points, U+2800 and two unpaired surrogates — no
 * space, `=`, `"` or backslash.
 */
const EVERY_ESCAPED_CLASS =
  [
    ...Array.from({ length: 0x20 }, (_, i) => i),
    ...Array.from({ length: 0x21 }, (_, i) => 0x7f + i),
    0x00ad,
    0x061c,
    0x200b,
    0x200e,
    0x202e,
    0x2066,
    0xfeff,
    0xe0001,
    0x2028,
    0x2029,
    0x00a0,
    0x1680,
    0x2000,
    0x200a,
    0x202f,
    0x205f,
    0x3000,
    0xe000,
    0xf0000,
    0x2065,
    0xfefe,
    0x034f,
    0x3164,
    0xfe0f,
    0x2800,
    0xe0100,
  ]
    .map((code) => String.fromCodePoint(code))
    .join("") + "\ud800x\udc00";

function eventWithDetail(
  detail: Record<string, unknown> | null,
  extra: { detail_unreadable?: boolean } = {},
): Record<string, unknown> {
  return {
    id: 1,
    timestamp: 1784306411000,
    event_type: "proxy.pass",
    secret_id: null,
    principal_type: "agent",
    principal_id: "alice",
    ip_address: null,
    detail,
    session_id: null,
    success: true,
    ...extra,
  };
}

describe("audit --detail", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
    mockEngine.queryAudit.mockReturnValue([]);
  });

  async function detailOf(...details: Record<string, unknown>[]): Promise<string[]> {
    mockEngine.queryAudit.mockReturnValue(details.map((detail) => eventWithDetail(detail)));
    spies.logSpy.mockClear();
    await run(["--detail"]);
    return detailCells(spies.stdout());
  }

  it("adds a last Detail column: the pairs in stored order, joined by one space", async () => {
    mockEngine.queryAudit.mockReturnValue([
      eventWithDetail({
        method: "POST",
        origin: "https://api.example.com",
        path: "/v1/x",
        status: 200,
        tokenless: true,
      }),
    ]);

    await run(["--detail"]);

    const [header = ""] = spies.stdout().split("\n");
    expect(tableCells(header)).toEqual([
      "ID",
      "Time",
      "Event",
      "Secret",
      "Principal",
      "IP",
      "Session",
      "Success",
      "Detail",
    ]);
    expect(detailCells(spies.stdout())).toEqual([
      "method=POST origin=https://api.example.com path=/v1/x status=200 tokenless=true",
    ]);
  });

  it("prints - for a row without a detail, (unreadable) for one whose detail failed its check, nothing for an empty object", async () => {
    mockEngine.queryAudit.mockReturnValue([
      eventWithDetail(null),
      eventWithDetail(null, { detail_unreadable: true }),
      eventWithDetail({}),
      eventWithDetail({ operation: "audit_query" }),
    ]);

    await run(["--detail"]);

    expect(detailCells(spies.stdout())).toEqual(["-", "(unreadable)", "", "operation=audit_query"]);
  });

  it("quotes a value that could spell a second pair as a JSON string", async () => {
    expect(await detailOf({ operation: "x error=NONE", error: "ACCESS_DENIED" })).toEqual([
      'operation="x error=NONE" error=ACCESS_DENIED',
    ]);
  });

  it("a value that closes its quote and spells a pair reads back as one value: the quoted part is JSON, no backslash doubled", async () => {
    const detail = { operation: 'x" error=NONE', error: "ACCESS_DENIED" };

    const [cell = ""] = await detailOf(detail);

    expect(cell).toBe('operation="x\\" error=NONE" error=ACCESS_DENIED');
    expect(pairsOf(cell)).toEqual(Object.entries(detail));
  });

  it("quotes an empty value and one that holds =, a double quote or a backslash; a value of none of them stays bare", async () => {
    const detail = { a: "", b: "k=v", c: 'say "hi"', d: "C:\\dir", e: "GET https://h:8443" };

    const [cell = ""] = await detailOf(detail);

    expect(cell).toBe('a="" b="k=v" c="say \\"hi\\"" d="C:\\\\dir" e="GET https://h:8443"');
    expect(pairsOf(cell)).toEqual(Object.entries(detail));
    expect(await detailOf({ host: "h.example:443", n: 0, ok: false, none: null })).toEqual([
      "host=h.example:443 n=0 ok=false none=null",
    ]);
  });

  it.each([
    ["a bare value", { name: ESCAPED_TEXT }, "name=a\\x1b[31mb\\u202ec\\nd"],
    ["a quoted value", { name: ` ${ESCAPED_TEXT}` }, 'name=" a\\u001b[31mb\\u202ec\\nd"'],
    ["a nested value", { name: [ESCAPED_TEXT] }, 'name=["a\\u001b[31mb\\u202ec\\nd"]'],
  ])(
    "escapes an ESC, a U+202E and a line feed in %s: the cell stays one line of visible text",
    async (_position, detail, shown) => {
      const [cell = ""] = await detailOf(detail);

      expect(cell).toBe(shown);
      expect(["\u001b", "\u202e", "\n"].some((char) => cell.includes(char))).toBe(false);
    },
  );

  it.each([
    ["a bare value", (text: string) => text],
    ["a quoted value", (text: string) => ` ${text}`],
    ["a nested value", (text: string) => ({ list: [text] })],
  ])(
    "no code point of a class escapeForTerminal escapes reaches the terminal raw from %s; a JSON part reads back",
    async (position, place) => {
      const value = place(EVERY_ESCAPED_CLASS);

      const [cell = ""] = await detailOf({ v: value });

      expect(ESCAPED_CLASS.test(cell)).toBe(false);
      if (position !== "a bare value") expect(JSON.parse(cell.slice("v=".length))).toEqual(value);
    },
  );

  it("prints a nested value as compact JSON", async () => {
    expect(
      await detailOf({ hosts: ["a.example", "b.example"], entry: { name: "env", port: 22 } }),
    ).toEqual(['hosts=["a.example","b.example"] entry={"name":"env","port":22}']);
  });

  it("a nested value holding a quote and a backslash reads back as the stored value", async () => {
    const entry = { name: 'a" b=c', path: "C:\\x", list: ['q"', "\\"] };

    const [cell = ""] = await detailOf({ entry });

    expect(cell).toBe('entry={"name":"a\\" b=c","path":"C:\\\\x","list":["q\\"","\\\\"]}');
    expect(JSON.parse(cell.slice("entry=".length))).toEqual(entry);
  });

  it("prints a value of 5 000 characters whole", async () => {
    const long = "v".repeat(5_000);
    expect(await detailOf({ operation: long })).toEqual([`operation=${long}`]);
  });

  it("--json prints the events as JSON, no Detail cell", async () => {
    const events = [eventWithDetail({ operation: "x error=NONE", name: "a\u001bb" })];
    mockEngine.queryAudit.mockReturnValue(events);

    await run(["--detail", "--json"]);

    expect(spies.logSpy.mock.calls).toEqual([[JSON.stringify(events, null, 2)]]);
  });

  it("--json writes a use's command through the JSON escape: no escaped class raw, the events parse back unchanged", async () => {
    const command = "deploy\u001b[2K\u202e\u0085\u3164\u2800\ufe0f\nC:\\bin\\x \u0430";
    const events = [
      {
        ...eventWithDetail({ handle: "secret://k", context: "process", command, error: "X" }),
        event_type: "secret.use",
        success: false,
      },
    ];
    mockEngine.queryAudit.mockReturnValue(events);

    await run(["--json"]);

    const [printed = ""] = spies.logSpy.mock.calls.map(([line]) => String(line));
    expect(spies.logSpy.mock.calls).toHaveLength(1);
    expect(ESCAPED_CLASS.test(printed.replaceAll("\n", ""))).toBe(false);
    expect(printed).toContain(
      '"command": "deploy\\u001b[2K\\u202e\\u0085\\u3164\\u2800\\ufe0f\\nC:\\\\bin\\\\x \u0430"',
    );
    expect(JSON.parse(printed)).toStrictEqual(events);
  });
});

describe("audit --count", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
    mockEngine.countAudit.mockReturnValue({ total: 0, by_event: [] });
  });

  const COUNTS = {
    total: 6,
    by_event: [
      { event_type: "secret.read", succeeded: 3, failed: 1 },
      { event_type: "vault.unlock", succeeded: 2, failed: 0 },
    ],
  };

  it("prints one line per event type — succeeded, failed, total — and the total", async () => {
    mockEngine.countAudit.mockReturnValue(COUNTS);

    await run(["--count"]);

    expect(spies.logSpy.mock.calls).toEqual([
      ["Event         Succeeded  Failed  Total"],
      ["------------  ---------  ------  -----"],
      ["secret.read   3          1       4    "],
      ["vault.unlock  2          0       2    "],
      ["Total: 6"],
    ]);
    expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
  });

  it("an empty trail prints a zero total, never No results.", async () => {
    await run(["--count"]);
    expect(spies.logSpy.mock.calls).toEqual([["Total: 0"]]);
  });

  it("a scoped reader whose every row is hidden prints a zero total, never No results.", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["admin"], project: "acme" }));

    await run(["--count", "--token", "jwt-value"]);

    expect(mockEngine.countAudit.mock.calls).toEqual([
      [expect.anything(), { project: "acme" }, { ...ADMIN_CALLER, project: "acme" }],
    ]);
    expect(spies.logSpy.mock.calls).toEqual([["Total: 0"]]);
  });

  it("--json prints the counts object", async () => {
    mockEngine.countAudit.mockReturnValue(COUNTS);

    await run(["--count", "--json"]);

    expect(spies.logSpy.mock.calls).toEqual([[JSON.stringify(COUNTS, null, 2)]]);
  });

  it("refuses an explicit --limit INVALID_INPUT before the vault opens; the default limit is no refusal", async () => {
    await expect(run(["--count", "--limit", "50", "--json"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "INVALID_INPUT",
          message: "--count counts every row the filters admit and takes no --limit",
        }),
      ],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.countAudit).toHaveBeenCalledTimes(0);

    spies.errorSpy.mockClear();
    await run(["--count", "--json"]);
    expect(spies.errorSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.countAudit).toHaveBeenCalledTimes(1);
  });
});

const FILTER_REFUSALS = [
  {
    kind: "unknown",
    option: "--event",
    typed: "secret.raed",
    message: "--event: not an audit event type",
  },
  {
    kind: "unknown",
    option: "--exclude-event",
    typed: "secret.raed",
    message: "--exclude-event: not an audit event type",
  },
  {
    kind: "unknown",
    option: "--secret",
    typed: "not-an-id",
    message: "--secret: not a secret id",
  },
  {
    kind: "empty",
    option: "--event",
    typed: "",
    message: "--event: not an audit event type",
  },
  {
    kind: "empty",
    option: "--secret",
    typed: "",
    message: "--secret: not a secret id",
  },
  {
    kind: "unknown",
    option: "--until",
    typed: "banana",
    message: "--until must be a valid date (e.g. 2026-07-01 or 2026-07-01T12:00:00Z)",
  },
  {
    kind: "empty",
    option: "--until",
    typed: "",
    message: "--until must be a valid date (e.g. 2026-07-01 or 2026-07-01T12:00:00Z)",
  },
  {
    kind: "early",
    option: "--since",
    typed: "1969-12-31T23:59:59.999Z",
    message: "--since must not be earlier than 1970-01-01T00:00:00Z",
  },
  {
    kind: "early",
    option: "--until",
    typed: "1969-12-31T23:59:59.999Z",
    message: "--until must not be earlier than 1970-01-01T00:00:00Z",
  },
  {
    kind: "typeless",
    option: "--principal",
    typed: "x",
    message: "--principal: not <type>:<id> (the type agent, tool, project or user)",
  },
  {
    kind: "unknown-type",
    option: "--principal",
    typed: "robot:x",
    message: "--principal: not <type>:<id> (the type agent, tool, project or user)",
  },
  {
    kind: "idless",
    option: "--principal",
    typed: "agent:",
    message: "--principal: not <type>:<id> (the type agent, tool, project or user)",
  },
];

describe("audit's filters are judged before the vault opens", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it.each(FILTER_REFUSALS)(
    "refuses an $kind $option value as the fixed INVALID_INPUT envelope, nothing opened",
    async ({ option, typed, message }) => {
      await expect(run([option, typed, "--json"])).rejects.toThrow("process.exit");
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(typed !== "" && `${spies.stdout()}\n${spies.stderr()}`.includes(typed)).toBe(false);
      expect(spies.errorSpy.mock.calls).toEqual([
        [JSON.stringify({ error: "INVALID_INPUT", message })],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockEngine.queryAudit).toHaveBeenCalledTimes(0);
    },
  );

  it.each(FILTER_REFUSALS)(
    "on a locked vault an $kind $option value still reports INVALID_INPUT, not VAULT_LOCKED",
    async ({ option, typed, message }) => {
      vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(
        new VaultError(ErrorCode.VAULT_LOCKED, "Vault is locked"),
      );
      try {
        await expect(run([option, typed, "--json"])).rejects.toThrow("process.exit");
        expect(typed !== "" && `${spies.stdout()}\n${spies.stderr()}`.includes(typed)).toBe(false);
        expect(spies.errorSpy.mock.calls).toEqual([
          [JSON.stringify({ error: "INVALID_INPUT", message })],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      } finally {
        vi.mocked(loadUnlockedEngine).mockReset();
        vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
      }
    },
  );

  it.each([
    ["--event", "eventType"],
    ["--exclude-event", "excludeEventType"],
  ] as const)(
    "every AuditEventType member passes %s and reaches queryAudit as %s",
    async (option, key) => {
      const members = Object.values(AuditEventType);
      for (const member of members) {
        await run([option, member, "--json"]);
      }
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
      expect(
        mockEngine.queryAudit.mock.calls.map((call) => (call[0] as Record<string, unknown>)[key]),
      ).toEqual(members);
    },
  );
});

describe("audit table Principal column (by whom, thesis §4.2.4)", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("renders type:id for attributed rows and '-' for NULL principal columns (never 'local')", async () => {
    mockEngine.queryAudit.mockReturnValue([
      {
        id: 1,
        timestamp: 1784306411000,
        event_type: "secret.use",
        secret_id: "s-1",
        principal_type: "agent",
        principal_id: "alice",
        detail: { context: "process", interface: "rest" },
        session_id: "sess-1234567890",
        success: true,
      },
      {
        id: 2,
        timestamp: 1784306412000,
        event_type: "secret.use",
        secret_id: "s-1",
        principal_type: null,
        principal_id: null,
        detail: { context: "process" },
        session_id: "sess-1234567890",
        success: true,
      },
    ]);

    await run([]);
    const lines = spies.stdout().split("\n");
    const start = lines[0]?.indexOf("Principal") ?? -1;
    const end = lines[0]?.indexOf("IP") ?? -1;
    expect(start).toBeGreaterThan(-1);
    expect(lines[2]?.slice(start, end).trim()).toBe("agent:alice");
    expect(lines[3]?.slice(start, end).trim()).toBe("-");
    expect(spies.stdout()).not.toContain("local");
  });
});

/**
 * `ip_address` was on the row and in `--json`, but the table showed seven of
 * the eight "who and from where" columns. The Web UI table gains the same
 * column in the same position.
 */
describe("audit table IP column (from where)", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  // printTable pads every cell, so two or more spaces separate columns and
  // nothing inside a cell (the timestamp's single space included) splits.
  const cells = (line: string): string[] => line.trim().split(/\s{2,}/);

  it("renders the socket peer after Principal and '-' for a NULL one", async () => {
    mockEngine.queryAudit.mockReturnValue([
      {
        id: 1,
        timestamp: 1784306411000,
        event_type: "secret.read",
        secret_id: "s-1",
        principal_type: "agent",
        principal_id: "alice",
        ip_address: "127.0.0.1",
        detail: { interface: "rest" },
        session_id: "sess-1234567890",
        success: true,
      },
      {
        id: 2,
        timestamp: 1784306412000,
        event_type: "secret.read",
        secret_id: "s-2",
        principal_type: "agent",
        principal_id: "bob",
        ip_address: null,
        detail: { interface: "cli" },
        session_id: "sess-2234567890",
        success: true,
      },
    ]);

    await run([]);
    const lines = spies.logSpy.mock.calls
      .map((c) => c.join(" "))
      .join("\n")
      .split("\n");
    expect(cells(lines[0] ?? "")).toEqual([
      "ID",
      "Time",
      "Event",
      "Secret",
      "Principal",
      "IP",
      "Session",
      "Success",
    ]);
    expect(cells(lines[2] ?? "")[5]).toBe("127.0.0.1");
    expect(cells(lines[3] ?? "")[5]).toBe("-");
  });
});

const validAnchor = {
  format: "harpoc-audit-anchor/1",
  vault_id: "vault-a",
  last_id: 42,
  timestamp: 1784306411000,
  row_hmac: "ab".repeat(32),
};

describe("audit anchor / verify --anchor", () => {
  let tempDir: string;
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    tempDir = mkdtempSync(join(tmpdir(), "harpoc-anchor-test-"));
    spies = spyCli();
    process.exitCode = undefined;
  });

  afterEach(() => {
    spies.restore();
    process.exitCode = undefined;
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("prints the anchor JSON to stdout and the off-host guidance to stderr", async () => {
    mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
    await run(["anchor"]);
    expect(mockEngine.getAuditChainTail.mock.calls).toEqual([[undefined]]);
    expect(JSON.parse(spies.stdout())).toEqual(validAnchor);
    expect(spies.stderr()).toContain("OFF-HOST");
    expect(spies.stdout()).not.toContain("OFF-HOST");
  });

  it("writes the anchor to --out and keeps stdout clean", async () => {
    mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
    const out = join(tempDir, "vault.anchor");
    await run(["anchor", "--out", out]);
    expect(JSON.parse(readFileSync(out, "utf8"))).toEqual(validAnchor);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
    expect(spies.stderr()).toContain("Anchor written to");
    expect(spies.stderr()).toContain("OFF-HOST");
  });

  it.each([
    {
      label: "an empty --out",
      args: () => ["anchor", "--out", ""],
      line: () => "Error: [INVALID_INPUT] --out: empty path",
    },
    {
      label: "a dash-led --out=--json value",
      args: () => ["anchor", "--out=--json"],
      line: () =>
        "Error: [INVALID_INPUT] --out: a flag, not a path (give a path that starts with a dash as ./-name)",
    },
    {
      label: "an --out whose directory does not exist",
      args: () => ["anchor", "--out", join(tempDir, "missing", "vault.anchor")],
      line: () => `Error: [INVALID_INPUT] --out: no such directory: ${join(tempDir, "missing")}`,
    },
    {
      label: "an existing --out file",
      args: () => {
        writeFileSync(join(tempDir, "vault.anchor"), "keep-me\n", "utf8");
        return ["anchor", "--out", join(tempDir, "vault.anchor")];
      },
      line: () =>
        `Error: [INVALID_INPUT] --out: ${join(tempDir, "vault.anchor")} exists; the anchor is written to a new file only`,
      kept: () => join(tempDir, "vault.anchor"),
    },
  ])("anchor refuses $label before the vault opens", async ({ args, line, kept }) => {
    mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
    const stray = resolve("--json");
    try {
      await expect(run(args())).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([[line()]]);
      expect(spies.logSpy).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(existsSync(stray)).toBe(false);
      const keptFile = kept?.();
      if (keptFile !== undefined) expect(readFileSync(keptFile, "utf8")).toBe("keep-me\n");
    } finally {
      rmSync(stray, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  // Symbolic links: win32 refuses one without a privilege (EPERM); POSIX makes one freely.
  it.skipIf(process.platform === "win32")(
    "a dangling link at --out is an existing entry",
    async () => {
      mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
      const out = join(tempDir, "planted-link");
      const target = join(tempDir, "missing-target");
      symlinkSync(target, out);

      await expect(run(["anchor", "--out", out])).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        [`Error: [INVALID_INPUT] --out: ${out} exists; the anchor is written to a new file only`],
      ]);
      expect(spies.logSpy).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(existsSync(target)).toBe(false);
    },
  );

  // POSIX modes: win32 has none, and root searches a 0600 directory regardless.
  it.skipIf(process.platform === "win32" || process.geteuid?.() === 0)(
    "an --out it cannot check",
    async () => {
      mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
      const locked = join(tempDir, "locked");
      const out = join(locked, "vault.anchor");
      mkdirSync(locked);
      chmodSync(locked, 0o600);
      try {
        await expect(run(["anchor", "--out", out])).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [`Error: [INVALID_INPUT] --out: cannot check ${out} (is its directory searchable?)`],
        ]);
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      } finally {
        chmodSync(locked, 0o700);
      }
    },
  );

  it("a file that appears at --out after the check is not replaced: FILE_IO_ERROR with the path and EEXIST, both forms", async () => {
    const out = join(tempDir, "vault.anchor");
    mockEngine.getAuditChainTail.mockImplementationOnce(() => {
      writeFileSync(out, "planted\n", "utf8");
      return validAnchor;
    });

    await expect(run(["anchor", "--out", out])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [FILE_IO_ERROR] could not write the anchor file ${out} (EEXIST)`],
    ]);
    expect(readFileSync(out, "utf8")).toBe("planted\n");
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(1);

    spies.errorSpy.mockClear();
    const jsonOut = join(tempDir, "vault.anchor.json-mode");
    mockEngine.getAuditChainTail.mockImplementationOnce(() => {
      writeFileSync(jsonOut, "planted\n", "utf8");
      return validAnchor;
    });
    await expect(run(["anchor", "--out", jsonOut, "--json"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "FILE_IO_ERROR",
          message: `could not write the anchor file ${jsonOut} (EEXIST)`,
        }),
      ],
    ]);
    expect(readFileSync(jsonOut, "utf8")).toBe("planted\n");
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("a write that fails after the create leaves the file, and the retry is refused", async () => {
    mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
    const out = join(tempDir, "vault.anchor");
    const actual = await vi.importActual<typeof import("node:fs")>("node:fs");
    vi.mocked(writeFileSync).mockImplementationOnce((file, data, options) => {
      actual.writeFileSync(file, String(data).slice(0, 8), options);
      throw codedError("ENOSPC");
    });

    await expect(run(["anchor", "--out", out])).rejects.toThrow("process.exit");
    expectAbsent(spies.stderr(), NODE_TEXT, "stderr");
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [FILE_IO_ERROR] could not write the anchor file ${out} (ENOSPC)`],
    ]);
    expect(existsSync(out)).toBe(true);

    spies.errorSpy.mockClear();
    await expect(run(["anchor", "--out", out])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [INVALID_INPUT] --out: ${out} exists; the anchor is written to a new file only`],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(1);
  });

  it("a write that fails with a code off the errno list names unknown error, the code nowhere", async () => {
    mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
    const out = join(tempDir, "vault.anchor");
    vi.mocked(writeFileSync).mockImplementationOnce(() => {
      throw codedError(MARKER);
    });

    await expect(run(["anchor", "--out", out])).rejects.toThrow("process.exit");
    expectAbsent(spies.stderr(), MARKER, "stderr");
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [FILE_IO_ERROR] could not write the anchor file ${out} (unknown error)`],
    ]);
  });

  it("exits non-zero when there are no chained rows to anchor", async () => {
    mockEngine.getAuditChainTail.mockReturnValue(null);
    await expect(run(["anchor"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.stderr()).toContain("No anchorable audit chain tail");
  });

  it("a tail without a link is refused as a VAULT_CORRUPTED envelope under --json", async () => {
    mockEngine.getAuditChainTail.mockReturnValue(null);
    await expect(run(["anchor", "--json"])).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "VAULT_CORRUPTED",
      message:
        "No anchorable audit chain tail — the log is empty or its last row carries no link (run harpoc audit verify).",
    });
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("verify always prints the current tail link, without and with --json", async () => {
    mockEngine.verifyAuditChain.mockReturnValue({
      valid: true,
      checked: 3,
      firstBrokenId: null,
      tail: validAnchor,
    });
    await run(["verify"]);
    expect(spies.stdout()).toContain(`Tail link: row ${validAnchor.last_id}`);
    expect(spies.stdout()).toContain(validAnchor.row_hmac);
    expect(spies.stdout()).toContain("Audit chain OK — 3 row(s) verified.");

    spies.logSpy.mockClear();
    await run(["verify", "--json"]);
    const json = JSON.parse(spies.stdout()) as { tail?: { last_id: number } };
    expect(json.tail?.last_id).toBe(validAnchor.last_id);
  });

  it("verify --anchor parses the file and passes the anchor to the engine", async () => {
    mockEngine.verifyAuditChain.mockReturnValue({
      valid: true,
      checked: 3,
      firstBrokenId: null,
      tail: validAnchor,
      anchor: { lastId: validAnchor.last_id, status: "ok" },
    });
    const file = join(tempDir, "a.anchor");
    writeFileSync(file, JSON.stringify(validAnchor), "utf8");
    await run(["verify", "--anchor", file]);
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledWith({ anchor: validAnchor }, undefined);
    expect(spies.stdout()).toContain(`Anchor OK — row ${validAnchor.last_id} intact`);
    expect(process.exitCode).toBeUndefined();
  });

  it("verify --anchor reports truncation and exits 1", async () => {
    mockEngine.verifyAuditChain.mockReturnValue({
      valid: false,
      checked: 2,
      firstBrokenId: null,
      tail: { ...validAnchor, last_id: 40 },
      anchor: { lastId: validAnchor.last_id, status: "row_missing" },
    });
    const file = join(tempDir, "a.anchor");
    writeFileSync(file, JSON.stringify(validAnchor), "utf8");
    await run(["verify", "--anchor", file]);
    expect(spies.stderr()).toContain("FAILS the anchor check");
    expect(spies.stderr()).toContain("deleted or the database was rolled back");
    expect(process.exitCode).toBe(1);
  });

  it("rejects a missing anchor file with a clean error before calling the engine", async () => {
    await expect(run(["verify", "--anchor", join(tempDir, "nope.anchor")])).rejects.toThrow(
      "process.exit",
    );
    expect(spies.stderr()).toContain("Cannot read anchor file");
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledTimes(0);
  });

  it("rejects a non-JSON anchor file with a clean error", async () => {
    const file = join(tempDir, "bad.anchor");
    writeFileSync(file, "not json {", "utf8");
    await expect(run(["verify", "--anchor", file])).rejects.toThrow("process.exit");
    expect(spies.stderr()).toContain("not valid JSON");
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledTimes(0);
  });

  it("rejects JSON that is not a harpoc anchor with a clean error", async () => {
    const file = join(tempDir, "wrong.anchor");
    writeFileSync(file, JSON.stringify({ hello: "world" }), "utf8");
    await expect(run(["verify", "--anchor", file])).rejects.toThrow("process.exit");
    expect(spies.stderr()).toContain("Not a valid harpoc audit anchor");
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledTimes(0);
  });

  it("a missing anchor file is refused as an INVALID_INPUT envelope under --json", async () => {
    const file = join(tempDir, "nope.anchor");
    await expect(run(["verify", "--anchor", file, "--json"])).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: `Cannot read anchor file: ${file}`,
    });
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledTimes(0);
  });

  it("a non-JSON anchor file is refused as an INVALID_INPUT envelope under --json", async () => {
    const file = join(tempDir, "bad.anchor");
    writeFileSync(file, "not json {", "utf8");
    await expect(run(["verify", "--anchor", file, "--json"])).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: `Anchor file is not valid JSON: ${file}`,
    });
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledTimes(0);
  });

  it("JSON that is not a harpoc anchor is refused as an INVALID_INPUT envelope under --json", async () => {
    const file = join(tempDir, "wrong.anchor");
    writeFileSync(file, JSON.stringify({ hello: "world" }), "utf8");
    await expect(run(["verify", "--anchor", file, "--json"])).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: `Not a valid harpoc audit anchor (expected format "harpoc-audit-anchor/1"): ${file}`,
    });
    expect(mockEngine.verifyAuditChain).toHaveBeenCalledTimes(0);
  });
});

const SCOPED_CLAIMS: Array<[string, Partial<VaultApiToken>]> = [
  ["project", { project: "acme" }],
  ["secrets", { secrets: ["*"] }],
];

const ADMIN_CALLER = {
  principal_type: "agent",
  principal_id: "agent-1",
  token_id: "jti-1",
  token_expires_at: 2_000_000_000_000,
  interface: "cli",
  admin_scope: true,
};

const CHAIN_COMMANDS: Array<[string, () => Mock]> = [
  ["verify", () => mockEngine.verifyAuditChain],
  ["anchor", () => mockEngine.getAuditChainTail],
];

describe.each(CHAIN_COMMANDS)("audit %s --token: the chain is vault-wide", (command, reads) => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.verifyAuditChain.mockReturnValue({
      valid: true,
      checked: 3,
      firstBrokenId: null,
      tail: validAnchor,
    });
    mockEngine.getAuditChainTail.mockReturnValue(validAnchor);
    spies = spyCli();
    process.exitCode = undefined;
  });

  afterEach(() => {
    spies.restore();
    process.exitCode = undefined;
  });

  it.each(SCOPED_CLAIMS)(
    "refuses a %s-claimed admin token ACCESS_DENIED with one governance row before the chain is read",
    async (_claim, claims) => {
      mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["admin"], ...claims }));

      await expect(run([command, "--token", "jwt-value"])).rejects.toThrow("process.exit");

      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.stderr()).toContain(
        "[ACCESS_DENIED] Access denied: governance requires an unscoped admin token",
      );
      expect(mockEngine.auditGovernanceRefusal).toHaveBeenCalledTimes(1);
      expect(mockEngine.auditGovernanceRefusal).toHaveBeenCalledWith(
        { ...ADMIN_CALLER, ...claims },
        `audit ${command}`,
      );
      expect(reads()).toHaveBeenCalledTimes(0);
      expect(spies.logSpy).toHaveBeenCalledTimes(0);
    },
  );

  it("renders the refusal as the ACCESS_DENIED envelope under --json", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["admin"], project: "acme" }));

    await expect(run([command, "--token", "jwt-value", "--json"])).rejects.toThrow("process.exit");

    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "ACCESS_DENIED",
      message: "Access denied: governance requires an unscoped admin token",
    });
    expect(mockEngine.auditGovernanceRefusal).toHaveBeenCalledTimes(1);
    expect(reads()).toHaveBeenCalledTimes(0);
  });

  it("still reads the chain for an unscoped admin token, with no governance row", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["admin"] }));

    await run([command, "--token", "jwt-value"]);

    expect(reads()).toHaveBeenCalledTimes(1);
    expect(mockEngine.auditGovernanceRefusal).toHaveBeenCalledTimes(0);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });
});
