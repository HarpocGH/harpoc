import { describe, expect, it } from "vitest";
import {
  AuditEventType,
  ErrorCode,
  MAX_MCP_CRASH_STDERR_TAIL_CHARS,
  MAX_MCP_STDERR_BYTES,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { MARKER, capCases, capForms } from "./__fixtures__/cap-walk.js";
import { fakeEntry, recordingLogger } from "./__fixtures__/mcp-downstream.js";
import { CappedOutput } from "./capped-output.js";
import { McpConnectionRegistry } from "./mcp-registry.js";
import type { StdioChildTransport } from "./mcp-stdio-transport.js";
import { redactionReach } from "./output-sanitizer.js";

const WIDE = "Zq7\u20ac\u00fc\u{1f511}9x";
const LONG = "long-value-0123456789-abcdefgh";
const PAD = ".".repeat(100);

/** The `stderr_tail` of the `mcp.crash` row of a child that wrote `bytes` to its standard error. */
async function crashTail(bytes: Buffer, redact: string | undefined): Promise<unknown> {
  const { logger, rows } = recordingLogger();
  const registry = new McpConnectionRegistry(logger);
  const stderrTail = new CappedOutput(
    MAX_MCP_STDERR_BYTES,
    redact === undefined ? 0 : redactionReach([redact]),
  );
  stderrTail.push(bytes);
  const entry = {
    ...fakeEntry("tail-mcp", "s1", () => Promise.resolve()),
    stdioTransport: {
      exitInfo: { code: 1, signal: null },
      killSync: () => undefined,
      stderrTail,
    } as unknown as StdioChildTransport,
    ...(redact === undefined ? {} : { redact }),
  };
  await expectVaultError(
    () => registry.acquire("s1", () => Promise.resolve(entry)),
    ErrorCode.MCP_SERVER_CRASHED,
  );
  return rows.find((row) => row.eventType === AuditEventType.MCP_CRASH)?.detail?.stderr_tail;
}

/**
 * A stream whose last `MAX_MCP_CRASH_STDERR_TAIL_CHARS` characters begin `inside` characters
 * in front of the end of `value`, and the tail it must leave: the last characters of the
 * redacted text, begun at the marker where they would begin inside it.
 */
function atTheFront(value: string, inside: number): { raw: string; tail: string } {
  const fill = "0123456789".repeat(205).slice(0, MAX_MCP_CRASH_STDERR_TAIL_CHARS - inside);
  const redacted = PAD + MARKER + fill;
  const start = redacted.length - MAX_MCP_CRASH_STDERR_TAIL_CHARS;
  const cutsMarker = start > PAD.length && start < PAD.length + MARKER.length;
  return { raw: PAD + value + fill, tail: redacted.slice(cutsMarker ? PAD.length : start) };
}

describe("the mcp.crash row's stderr tail — a value at the capture's cap", () => {
  it.each(capForms(WIDE).map((form) => ({ title: form.name, form })))(
    "the $title form leaves one whole marker and nothing behind it at every offset across the cap",
    async ({ form }) => {
      const wrong: string[] = [];
      for (const walked of capCases(form, MAX_MCP_STDERR_BYTES)) {
        const tail = await crashTail(walked.bytes, WIDE);
        if (tail !== walked.text.slice(-MAX_MCP_CRASH_STDERR_TAIL_CHARS)) wrong.push(walked.label);
      }
      expect(wrong).toEqual([]);
    },
  );
});

describe("the mcp.crash row — a value at the front of the stderr tail", () => {
  it.each([WIDE, LONG].map((value, index) => ({ n: index + 1, value })))(
    "value $n leaves one whole marker or none at every offset across the front",
    async ({ value }) => {
      const wrong: number[] = [];
      for (let inside = 0; inside <= value.length; inside++) {
        const { raw, tail } = atTheFront(value, inside);
        if ((await crashTail(Buffer.from(raw, "utf8"), value)) !== tail) wrong.push(inside);
      }
      expect(wrong).toEqual([]);
    },
  );
});

describe("the mcp.crash row's stderr tail — a text no longer than the tail", () => {
  it("is returned whole however long its redaction is", async () => {
    const raw = "a".repeat(MAX_MCP_CRASH_STDERR_TAIL_CHARS);
    const whole = MARKER.repeat(MAX_MCP_CRASH_STDERR_TAIL_CHARS);
    expect((await crashTail(Buffer.from(raw, "utf8"), "a")) === whole).toBe(true);
  });
});

describe("the mcp.crash row's stderr tail — without a value", () => {
  it("is the last MAX_MCP_CRASH_STDERR_TAIL_CHARS characters of the capture as they stand", async () => {
    const raw = PAD + WIDE + "0123456789".repeat(300);
    expect(await crashTail(Buffer.from(raw, "utf8"), undefined)).toBe(
      raw.slice(-MAX_MCP_CRASH_STDERR_TAIL_CHARS),
    );
  });
});
