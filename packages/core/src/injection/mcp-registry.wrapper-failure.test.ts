import { describe, expect, it } from "vitest";
import { MAX_MCP_STDERR_BYTES, MAX_MCP_WRAPPER_FAILURE_CHARS } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { MARKER, capForms, lineCases } from "./__fixtures__/cap-walk.js";
import { CappedOutput } from "./capped-output.js";
import { sanitizeWrapperFailureLine } from "./mcp-registry.js";
import { redactionReach } from "./output-sanitizer.js";

const WIDE = "Zq7\u20ac\u00fc\u{1f511}9x";
const WIDE_EDGES = "\u20ack3y-p\u00e4ssw\u{1f511}";
const LINED = "upper-half\nlower-half";
const LINED_CRLF = "upper-half\r\nlower-half";
const SPACED = "value-with-a-tail \t";
const OTHER = "s3cret-value";
const HEAD = "harpoc-job: ";

const WALKS = [WIDE, WIDE_EDGES].flatMap((value, index) =>
  capForms(value).map((form) => ({
    title: `${form.name} form of value ${String(index + 1)}`,
    value,
    form,
  })),
);

function lineOf(stderr: string, value: string): string {
  const ring = new CappedOutput(MAX_MCP_STDERR_BYTES, redactionReach([value]));
  ring.push(Buffer.from(stderr, "utf8"));
  return sanitizeWrapperFailureLine(ring, value);
}

describe("sanitizeWrapperFailureLine — a value at the line's cut", () => {
  it.each(WALKS)(
    "the $title leaves one whole marker or none at every offset across the cut",
    ({ value, form }) => {
      const wrong: string[] = [];
      for (const walked of lineCases(form, HEAD, MAX_MCP_WRAPPER_FAILURE_CHARS)) {
        if (lineOf(`${walked.line}\nsecond line`, value) !== walked.text) wrong.push(walked.label);
      }
      expect(wrong).toEqual([]);
    },
  );

  it("ends at most 9 characters behind the cut, where a marker lies across it", () => {
    const front = HEAD + ".".repeat(MAX_MCP_WRAPPER_FAILURE_CHARS - 1 - HEAD.length);
    const line = lineOf(`${front}${OTHER} behind`, OTHER);
    expectAbsent(line, OTHER.slice(0, 1), "the line");
    expect(line).toBe(front + MARKER);
    expect(line).toHaveLength(MAX_MCP_WRAPPER_FAILURE_CHARS + 9);
  });
});

describe("sanitizeWrapperFailureLine — a value the line's own steps would break", () => {
  it.each([
    ["a line feed", LINED],
    ["a carriage return and a line feed", LINED_CRLF],
  ])("a value that holds %s is redacted whole, the line run to its end", (_title, value) => {
    const line = lineOf(`${HEAD}failed env=${value} after\nsecond line`, value);
    expectAbsent(line, value.slice(0, 5), "the line");
    expect(line).toBe(`${HEAD}failed env=${MARKER} after`);
  });

  it.each([
    ["at the stream's end", ""],
    ["in front of a second line", "\nsecond line"],
    ["in front of a carriage return and a second line", "\r\nsecond line"],
  ])(
    "a value that ends in white space at the line's end, %s, is redacted whole",
    (_title, rest) => {
      const line = lineOf(`${HEAD}failed env=${SPACED}${rest}`, SPACED);
      expectAbsent(line, SPACED.slice(0, 5), "the line");
      expect(line).toBe(`${HEAD}failed env=${MARKER}`);
    },
  );
});

describe("sanitizeWrapperFailureLine — a line without a value", () => {
  it("is its first line, trimmed and cut at MAX_MCP_WRAPPER_FAILURE_CHARS, byte for byte", () => {
    expect(lineOf(`  ${HEAD}CreateProcess failed: 3 \t\r\nsecond line\n`, OTHER)).toBe(
      `${HEAD}CreateProcess failed: 3`,
    );
    const long = HEAD + "x".repeat(700);
    expect(lineOf(long, OTHER)).toBe(long.slice(0, MAX_MCP_WRAPPER_FAILURE_CHARS));
    expect(lineOf(`${long}\nsecond line`, OTHER)).toBe(
      long.slice(0, MAX_MCP_WRAPPER_FAILURE_CHARS),
    );
  });

  it("still passes the pattern guard behind the cut", () => {
    expect(lineOf(`${HEAD}failed; token: ${"A".repeat(24)}; end`, OTHER)).toBe(
      `${HEAD}failed; token:${MARKER}; end`,
    );
  });
});
