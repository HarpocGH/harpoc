import { beforeEach, describe, expect, it, vi } from "vitest";
import { findEscapeTolerant } from "./escape-tolerant.js";
import { needlesFor, redactCapped, redactValues } from "./output-sanitizer.js";

vi.mock("./escape-tolerant.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./escape-tolerant.js")>();
  return { ...actual, findEscapeTolerant: vi.fn(actual.findEscapeTolerant) };
});

const LINED = "fake-line-one\nfake-line-two\n";
const COMPLETED = "fake-tail[";
const LIST = [LINED, COMPLETED];
const QUERY_VALUE = "p@ss w(o)rd!~x";
const NO_HIT = "a line\\nof output that holds neither value";
const BEHIND_THE_CAP = " and its slack \\t behind";
const QUERY_VALUE_AS_STORED = `a line\\nof output that prints ${QUERY_VALUE} as it is stored`;

const scans = vi.mocked(findEscapeTolerant);
const needleCount = (values: readonly string[]): number =>
  values
    .map(needlesFor)
    .reduce((sum, own) => sum + own.forms.length + own.lineEnds.length + own.query.length, 0);

beforeEach(() => {
  scans.mockClear();
});

describe("the scans one call makes, each of one form in one text", () => {
  it("a text that holds no value is scanned for each form once, for a list whose passes are united", () => {
    expect(redactValues(NO_HIT, LIST)).toBe(NO_HIT);
    expect(scans).toHaveBeenCalledTimes(needleCount(LIST));
  });

  it("a cut capture that holds no value is scanned with its slack, twice without it, and once more as the text returned, for a value with line ends", () => {
    expect(redactCapped(NO_HIT, `${NO_HIT}${BEHIND_THE_CAP}`, [LINED])).toBe(NO_HIT);
    expect(scans).toHaveBeenCalledTimes(4 * needleCount([LINED]));
  });

  it.each([
    ["alone", [QUERY_VALUE]],
    ["beside one that a marker completes", [QUERY_VALUE, COMPLETED]],
    ["beside one with line ends and one that a marker completes", [QUERY_VALUE, LINED, COMPLETED]],
  ])(
    "a value with a query form of its own costs one needle more, and no pass more — %s",
    (_label, values) => {
      expect(needlesFor(QUERY_VALUE).query.length).toBe(1);
      expect(redactValues(NO_HIT, values)).toBe(NO_HIT);
      expect(scans).toHaveBeenCalledTimes(needleCount(values));
    },
  );

  it("a capture cut at its cap that holds such a value, and nowhere its query form, is scanned no more often than one that holds nothing", () => {
    const out = redactCapped(QUERY_VALUE_AS_STORED, `${QUERY_VALUE_AS_STORED}${BEHIND_THE_CAP}`, [
      QUERY_VALUE,
    ]);
    expect(out).toBe(QUERY_VALUE_AS_STORED.replace(QUERY_VALUE, "[REDACTED]"));
    expect(scans).toHaveBeenCalledTimes(3 * needleCount([QUERY_VALUE]));
  });

  it("nor is a text that holds it, beside a value that a marker completes: one application finds it, a second nothing", () => {
    const values = [QUERY_VALUE, COMPLETED];
    expect(redactValues(QUERY_VALUE_AS_STORED, values)).toBe(
      QUERY_VALUE_AS_STORED.replace(QUERY_VALUE, "[REDACTED]"),
    );
    expect(scans).toHaveBeenCalledTimes(2 * needleCount(values));
  });

  it("a capture cut at its cap is scanned three times for such a value: with its slack, without it, and as the text returned", () => {
    expect(redactCapped(NO_HIT, `${NO_HIT}${BEHIND_THE_CAP}`, [QUERY_VALUE])).toBe(NO_HIT);
    expect(scans).toHaveBeenCalledTimes(3 * needleCount([QUERY_VALUE]));
  });
});
