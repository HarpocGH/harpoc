import { describe, expect, it } from "vitest";
import { capForms } from "./__fixtures__/cap-walk.js";
import { redactionReach } from "./output-sanitizer.js";

const WIDE = "Zq7\u20ac\u00fc\u{1f511}9x";
const PLAIN = "plainvalue0123456789";
const SYMBOLS = "?&=+/ #@";
const QUERY_ESCAPED = "~!'()~!'()~";
const UNPAIRED = "a\ud800b";
const LINED = "line-1-Zq7\nline-2-k3y\nline-3-9x\n";
const LINED_CR_LF = "line-1-Zq7\r\nline-2-k3y\r\nline-3-9x\r\n";
const LINED_MIXED = "line-1-Zq7\nline-2-k3y\r\nline-3-9x\n";

function byteLengths(value: string): { name: string; bytes: number }[] {
  return capForms(value).map((form) => ({
    name: form.name,
    bytes: Buffer.byteLength(form.text, "utf8"),
  }));
}

describe("redactionReach — the bytes a capture keeps behind its cap", () => {
  it("is 0 for an empty list and for a list of empty values", () => {
    expect(redactionReach([])).toBe(0);
    expect(redactionReach(["", ""])).toBe(0);
  });

  it("is six times the longest form the redaction seeks, the encodings counted", () => {
    expect(redactionReach([PLAIN])).toBe(6 * 2 * PLAIN.length);
    expect(redactionReach([WIDE])).toBe(6 * encodeURIComponent(WIDE).length);
    expect(redactionReach([SYMBOLS])).toBe(6 * 3 * SYMBOLS.length);
  });

  it("is the longest form's over every value of the list, not the values' sum", () => {
    expect(redactionReach([PLAIN, WIDE, SYMBOLS, PLAIN])).toBe(
      Math.max(redactionReach([PLAIN]), redactionReach([WIDE]), redactionReach([SYMBOLS])),
    );
  });

  it.each(
    [PLAIN, WIDE, SYMBOLS, LINED, LINED_CR_LF, LINED_MIXED, QUERY_ESCAPED].map((value, index) => ({
      n: index + 1,
      value,
    })),
  )("holds every form of value $n and its spelling in one escape layer", ({ value }) => {
    const reach = redactionReach([value]);
    expect(
      byteLengths(value)
        .filter((form) => form.bytes > reach)
        .map((form) => form.name),
    ).toEqual([]);
  });

  it.each([WIDE, SYMBOLS, QUERY_ESCAPED].map((value, index) => ({ n: index + 1, value })))(
    "is exactly the bytes of the longest form of value $n spelled in one escape layer",
    ({ value }) => {
      expect(Math.max(...byteLengths(value).map((form) => form.bytes))).toBe(
        redactionReach([value]),
      );
    },
  );

  it("throws for a value the redaction cannot encode, as the redaction does", () => {
    expect(() => redactionReach([UNPAIRED])).toThrow(URIError);
  });
});
