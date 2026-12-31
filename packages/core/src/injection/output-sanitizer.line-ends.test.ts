import { describe, expect, it, vi } from "vitest";
import { allZero, expectAbsent } from "@harpoc/test-utils";
import { referenceNeedles } from "./__fixtures__/redact-reference.js";
import {
  needlesFor,
  redactSecretEncodings,
  redactSpans,
  redactValues,
  redactionReach,
} from "./output-sanitizer.js";

const R = "[REDACTED]";
const FIRST_LINE = "fake-line-one-Zq7";
const MIDDLE_LINE = "fake-line-two-k3y";
const LAST_LINE = "fake-line-three-9x";
const LF_VALUE = `${FIRST_LINE}\n${MIDDLE_LINE}\n${LAST_LINE}\n`;
const MIXED_VALUE = `${FIRST_LINE}\n${MIDDLE_LINE}\r\n${LAST_LINE}\n`;
const CR_LF_VALUE = `${FIRST_LINE}\r\n${MIDDLE_LINE}\r\n${LAST_LINE}\r\n`;
const SINGLE_LINE = "single line/value+0123456789";
const HEX_SHAPED = "deadbeef01";
const LONE_CR = "carriage\rreturn-alone";
const NON_ASCII = "p\u00e4ss-w\u00f6rd-\u20ac";
const TOKEN_LINE = "fake-token-Zq7k3y9x-0123";
const TOKEN_LF = `${TOKEN_LINE}\n`;
const TOKEN_CR_LF = `${TOKEN_LINE}\r\n`;
const TOKEN_BASE64 = Buffer.from(TOKEN_LINE, "utf8").toString("base64");
const JSON_TOKENS = "1,\n2";
const JSON_DOCUMENT = '{\n"type": "fake_account",\n"private_key_id": "fake-0001"\n}';
const ESCAPE_LED = "n1\nt2";
const SHORT = "a\nb";
const OTHER_VALUE = 'p"w-Zq7';
const COMPLETED = "as[";
const RUN_VALUE = "sss\n";
const RUN_TEXT = "xassss\n";
const SPELLED_VALUE = "s\nt";
const BEHIND_VALUE = "\r\nt";
const SPELLED_TEXT = "xas\r\nt";
const BOTH_VALUE = "]\n]\n";
const BOTH_TEXT = "]\n]\n\n]\n]";
const BETWEEN_VALUE = "]q[";
const BETWEEN_TEXT = "sssqassss\n";
const UNRELATED_COMPLETED = "zq[";
const BEFORE_LF = "abc[";
const BEFORE_CR_LF = "x[R";
const JOINING = '","x":"';
const JOINED_LEFT = '{"k":"';
const MAX_STRUCTURAL_CHARS = 4 * 1024 * 1024;

const LF_TRIMMED = `${FIRST_LINE}\n${MIDDLE_LINE}\n${LAST_LINE}`;
const CR_LF_TRIMMED = `${FIRST_LINE}\r\n${MIDDLE_LINE}\r\n${LAST_LINE}`;
const MIXED_TRIMMED = `${FIRST_LINE}\n${MIDDLE_LINE}\r\n${LAST_LINE}`;
const LINE_END_LISTS = [
  {
    title: "LF at every line end",
    value: LF_VALUE,
    trimmed: LF_TRIMMED,
    spellings: [`${CR_LF_TRIMMED}\r\n`, CR_LF_TRIMMED],
  },
  {
    title: "CR LF at every line end",
    value: CR_LF_VALUE,
    trimmed: CR_LF_TRIMMED,
    spellings: [
      `${FIRST_LINE}\r\r\n${MIDDLE_LINE}\r\r\n${LAST_LINE}\r\r\n`,
      LF_VALUE,
      `${FIRST_LINE}\r\r\n${MIDDLE_LINE}\r\r\n${LAST_LINE}`,
      LF_TRIMMED,
    ],
  },
  {
    title: "mixed line ends",
    value: MIXED_VALUE,
    trimmed: MIXED_TRIMMED,
    spellings: [
      `${CR_LF_TRIMMED}\r\n`,
      `${FIRST_LINE}\r\n${MIDDLE_LINE}\r\r\n${LAST_LINE}\r\n`,
      LF_VALUE,
      CR_LF_TRIMMED,
      `${FIRST_LINE}\r\n${MIDDLE_LINE}\r\r\n${LAST_LINE}`,
      LF_TRIMMED,
    ],
  },
  {
    title: "one line and a final LF",
    value: TOKEN_LF,
    trimmed: TOKEN_LINE,
    spellings: [TOKEN_CR_LF],
  },
  {
    title: "one line and a final CR LF",
    value: TOKEN_CR_LF,
    trimmed: TOKEN_LINE,
    spellings: [`${TOKEN_LINE}\r\r\n`, TOKEN_LF],
  },
  {
    title: "a line feed inside and none at its end",
    value: LF_TRIMMED,
    trimmed: "",
    spellings: [CR_LF_TRIMMED],
  },
];

const withCrLf = (value: string): string => value.split(/\r?\n/).join("\r\n");
const sorted = (list: readonly string[]): string[] => [...list].sort();
const sameList = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((needle, index) => needle === b[index]);
const envelope = (value: string): string => JSON.stringify(JSON.stringify({ k: value }));
const twoLayers = (value: string): string => JSON.stringify(JSON.stringify(value)).slice(3, -3);
const oneLayer = (value: string): string => JSON.stringify(value).slice(1, -1);
const threeLayers = (value: string): string =>
  JSON.stringify(JSON.stringify(JSON.stringify(value))).slice(7, -7);

describe("redactSecretEncodings — a value with line feeds", () => {
  it("is redacted whole, as one marker, where it is written with CR LF and as stored", () => {
    const written = redactSecretEncodings(`begin\r\n${withCrLf(LF_VALUE)}end`, LF_VALUE);
    expectAbsent(written, FIRST_LINE, "the first line");
    expectAbsent(written, LAST_LINE, "the last line");
    const stored = redactSecretEncodings(`begin\n${LF_VALUE}end`, LF_VALUE);
    expectAbsent(stored, FIRST_LINE, "the first line, as stored");
    expect(written).toBe(`begin\r\n${R}end`);
    expect(stored).toBe(`begin\n${R}end`);
  });

  it("of mixed line ends is redacted whole where every line end is written CR LF, and as stored", () => {
    const written = redactSecretEncodings(`begin\r\n${withCrLf(MIXED_VALUE)}end`, MIXED_VALUE);
    expectAbsent(written, FIRST_LINE, "the first line");
    expectAbsent(written, LAST_LINE, "the last line");
    const stored = redactSecretEncodings(`begin\n${MIXED_VALUE}end`, MIXED_VALUE);
    expectAbsent(stored, FIRST_LINE, "the first line, as stored");
    expect(written).toBe(`begin\r\n${R}end`);
    expect(stored).toBe(`begin\n${R}end`);
  });

  it("that holds CR LF at every line end is found as stored", () => {
    const out = redactSecretEncodings(`begin\r\n${CR_LF_VALUE}end`, CR_LF_VALUE);
    expectAbsent(out, FIRST_LINE, "the first line");
    expect(out).toBe(`begin\r\n${R}end`);
  });
});

describe("redactSecretEncodings — a value that itself holds CR LF", () => {
  it.each([
    ["CR LF at every line end", CR_LF_VALUE],
    ["mixed line ends", MIXED_VALUE],
  ])(
    "stored with %s is redacted whole, as one marker, where every line feed is written CR LF, one behind a carriage return too",
    (_label, value) => {
      const out = redactSecretEncodings(`begin\r\n${value.split("\n").join("\r\n")}end`, value);
      expectAbsent(out, FIRST_LINE, "the first line");
      expectAbsent(out, LAST_LINE, "the last line");
      expect(out).toBe(`begin\r\n${R}end`);
    },
  );

  it.each([
    ["CR LF at every line end", CR_LF_VALUE],
    ["mixed line ends", MIXED_VALUE],
  ])(
    "stored with %s is redacted whole, as one marker, where every CR LF is written LF",
    (_label, value) => {
      const out = redactSecretEncodings(`begin\n${value.split("\r\n").join("\n")}end`, value);
      expectAbsent(out, FIRST_LINE, "the first line");
      expectAbsent(out, LAST_LINE, "the last line");
      expect(out).toBe(`begin\n${R}end`);
    },
  );
});

describe("redactSecretEncodings — a value printed without its final line end", () => {
  it.each([
    ["a final LF", TOKEN_LF],
    ["a final CR LF", TOKEN_CR_LF],
  ])(
    "of one line stored with %s is redacted raw, as base64 and in a JSON string",
    (_label, value) => {
      const raw = redactSecretEncodings(`token=${TOKEN_LINE};`, value);
      const encoded = redactSecretEncodings(`token=${TOKEN_BASE64};`, value);
      const quoted = redactSecretEncodings(JSON.stringify({ token: TOKEN_LINE }), value);
      expectAbsent(raw, TOKEN_LINE, "the raw text");
      expectAbsent(encoded, TOKEN_BASE64, "the base64 text");
      expectAbsent(quoted, TOKEN_LINE, "the JSON text");
      expect(raw).toBe(`token=${R};`);
      expect(encoded).toBe(`token=${R};`);
      expect(quoted).toBe(JSON.stringify({ token: R }));
    },
  );

  it.each([
    ["LF", LF_VALUE, "\n"],
    ["CR LF", CR_LF_VALUE, "\r\n"],
  ])(
    "of several lines stored with %s is redacted whole as stored, with CR LF, with LF and in a JSON string",
    (_label, value, end) => {
      const trimmed = value.slice(0, -end.length);
      const stored = redactSecretEncodings(`[${trimmed}]`, value);
      const crLf = redactSecretEncodings(`[${withCrLf(trimmed)}]`, value);
      const lf = redactSecretEncodings(`[${trimmed.split("\r\n").join("\n")}]`, value);
      const quoted = redactSecretEncodings(JSON.stringify({ key: trimmed }), value);
      for (const out of [stored, crLf, lf, quoted]) {
        expectAbsent(out, FIRST_LINE, "the first line");
        expectAbsent(out, LAST_LINE, "the last line");
      }
      expect(stored).toBe(`[${R}]`);
      expect(crLf).toBe(`[${R}]`);
      expect(lf).toBe(`[${R}]`);
      expect(quoted).toBe(JSON.stringify({ key: R }));
    },
  );
});

describe("redactValues — a line-end spelling whose marker stops a document from parsing", () => {
  it.each([
    ["JSON tokens", JSON_TOKENS, `[${withCrLf(JSON_TOKENS)}]`, `[${R}]`],
    ["a JSON document", JSON_DOCUMENT, withCrLf(JSON_DOCUMENT), R],
  ])(
    "the copy in a document carried as a string is still redacted — the spelling outside any string, the value's lines %s",
    (_label, value, bare, bareRedacted) => {
      const out = redactValues(`{"a":"${value}","b":${bare},"c":${envelope(value)}}`, [value]);
      expectAbsent(out, twoLayers(value), "the document carried as a string");
      expectAbsent(out, withCrLf(value), "the CR LF spelling");
      expect(out).toBe(`{"a":"${R}","b":${bareRedacted},"c":${envelope(R)}}`);
    },
  );

  it("the copy in a document carried as a string is still redacted — the escaped spelling behind a backslash that reads as an escape with the value's first character", () => {
    const out = redactValues(
      `{"a":"${ESCAPE_LED}","b":"x\\${oneLayer(withCrLf(ESCAPE_LED))}","c":${envelope(ESCAPE_LED)}}`,
      [ESCAPE_LED],
    );
    expectAbsent(out, twoLayers(ESCAPE_LED), "the document carried as a string");
    expectAbsent(out, oneLayer(withCrLf(ESCAPE_LED)), "the escaped CR LF spelling");
    expect(out).toBe(`{"a":"${R}","b":"x\\${R}","c":${envelope(R)}}`);
  });

  it("the copy in a document carried as a string is still redacted — a short value whose spelling's marker lengthens the text past the descent's bound", () => {
    const head = `{"a":"${SHORT}","b":"${oneLayer(withCrLf(SHORT))}","c":${envelope(SHORT)},"p":"`;
    const length = MAX_STRUCTURAL_CHARS - (R.length - SHORT.length);
    const padding = ".".repeat(length - head.length - 2);
    const out = redactValues(`${head}${padding}"}`, [SHORT]);
    const expected = `{"a":"${R}","b":"${R}","c":${envelope(R)},"p":"${padding}"}`;
    expectAbsent(out, twoLayers(SHORT), "the document carried as a string");
    expectAbsent(out, oneLayer(withCrLf(SHORT)), "the escaped CR LF spelling");
    expect(out.length).toBe(expected.length);
    expect(out === expected).toBe(true);
  });

  it("the copy of another value in a document carried as a string is still redacted", () => {
    const out = redactValues(
      `{"a":"${JSON_TOKENS}","b":[${withCrLf(JSON_TOKENS)}],"c":${envelope(OTHER_VALUE)}}`,
      [JSON_TOKENS, OTHER_VALUE],
    );
    expectAbsent(out, twoLayers(OTHER_VALUE), "the document carried as a string");
    expectAbsent(out, withCrLf(JSON_TOKENS), "the first value's CR LF spelling");
    expect(out).toBe(`{"a":"${R}","b":[${R}],"c":${envelope(R)}}`);
  });
});

describe("redactValues — a value that a marker completes beside a value with a line end", () => {
  it.each([
    [
      "a value without its final line end begins one character inside the completed one",
      RUN_TEXT,
      [COMPLETED, RUN_VALUE],
      `x${R}`,
    ],
    [
      "a CR LF spelling begins one character inside the completed one",
      SPELLED_TEXT,
      [COMPLETED, SPELLED_VALUE, BEHIND_VALUE],
      `x${R}`,
    ],
    ["one value is both", BOTH_TEXT, [BOTH_VALUE], R],
    [
      "a third value stands between a marker of each pass",
      BETWEEN_TEXT,
      [COMPLETED, RUN_VALUE, BETWEEN_VALUE],
      R,
    ],
  ])(
    "removes what the forms alone remove in a later application, and the result is stable — %s",
    (_label, text, values, expected) => {
      const out = redactValues(text, values);
      expect(out).toBe(expected);
      expect(redactValues(out, values)).toBe(out);
    },
  );

  it.each([
    ["a final LF", BEFORE_LF, `${BEFORE_LF}\n`, `abc${BEFORE_LF}\n`],
    ["a final CR LF", BEFORE_CR_LF, `${BEFORE_CR_LF}\r\n`, `x${BEFORE_CR_LF}\r\n`],
  ])(
    "a value whose form without its final line end a marker completes is applied again: one call removes it, a second changes nothing — %s",
    (_label, trimmed, value, text) => {
      const out = redactValues(text, [value]);
      expectAbsent(out, trimmed, "the value without its final line end");
      expect(out).toBe(R);
      expect(redactValues(out, [value])).toBe(out);
    },
  );

  it("gives as one list of spans, in the text's own coordinates, what both passes remove through all their applications", () => {
    expect(redactSpans(RUN_TEXT, [COMPLETED, RUN_VALUE])).toEqual([1, RUN_TEXT.length]);
    expect(redactSpans(BOTH_TEXT, [BOTH_VALUE])).toEqual([0, BOTH_TEXT.length]);
  });

  it("still redacts a nested value that the forms alone reach in their second application", () => {
    const right = `","d":${JSON.stringify(JSON.stringify({ echo: OTHER_VALUE }))}}`;
    const text = `{"a":"${oneLayer(JOINED_LEFT)}${JOINING}${oneLayer(right)}","b":[${withCrLf(JSON_TOKENS)}]}`;
    const values = [UNRELATED_COMPLETED, JOINING, OTHER_VALUE, JSON_TOKENS];
    const out = redactValues(text, values);
    const joined = `{"k":"${R}","d":${JSON.stringify(JSON.stringify({ echo: R }))}}`;
    expectAbsent(out, threeLayers(OTHER_VALUE), "the document two strings are joined into");
    expect(out).toBe(`{"a":"${oneLayer(joined)}","b":[${R}]}`);
    expect(redactValues(out, values)).toBe(out);
  });
});

describe("needlesFor — a value without a line end", () => {
  it.each([
    ["a plain value", SINGLE_LINE],
    ["a hex-shaped value", HEX_SHAPED],
    ["a value with a carriage return alone", LONE_CR],
    ["a value outside ASCII", NON_ASCII],
  ])("has the list it had and no line-end spelling — %s", (_label, value) => {
    const needles = needlesFor(value);
    expect(needles.forms.length).toBe(referenceNeedles(value).length);
    expect(sameList(needles.forms, referenceNeedles(value))).toBe(true);
    expect(needles.lineEnds.length).toBe(0);
  });

  it("has as its forms the value, its base64, base64url, hex, upper-case hex and percent form, in that order and nothing else", () => {
    const bytes = Buffer.from(SINGLE_LINE, "utf8");
    const needles = needlesFor(SINGLE_LINE);
    expect(needles.forms.length).toBe(6);
    expect(
      sameList(needles.forms, [
        SINGLE_LINE,
        bytes.toString("base64"),
        bytes.toString("base64url"),
        bytes.toString("hex"),
        bytes.toString("hex").toUpperCase(),
        encodeURIComponent(SINGLE_LINE),
      ]),
    ).toBe(true);
    expect(needles.lineEnds.length).toBe(0);
  });
});

describe("needlesFor — a value that holds a line end", () => {
  it.each(LINE_END_LISTS)(
    "keeps the list it had as its forms and has its line-end spellings beside them — $title",
    ({ value, spellings, trimmed }) => {
      const needles = needlesFor(value);
      const expected = [...spellings, ...referenceNeedles(trimmed)];
      expect(needles.forms.length).toBe(referenceNeedles(value).length);
      expect(sameList(needles.forms, referenceNeedles(value))).toBe(true);
      expect(new Set(expected).size).toBe(expected.length);
      expect(needles.lineEnds.length).toBe(expected.length);
      expect(sameList(sorted(needles.lineEnds), sorted(expected))).toBe(true);
      expect(needles.lineEnds.filter((form) => needles.forms.includes(form)).length).toBe(0);
    },
  );

  it.each(LINE_END_LISTS)(
    "leaves the capture's slack at six times the longest form of the list it had — $title",
    ({ value }) => {
      const longest = Math.max(...referenceNeedles(value).map((form) => form.length));
      expect(redactionReach([value])).toBe(6 * longest);
    },
  );

  it("leaves no value in a buffer, the one of the value without its final line end included", () => {
    const spy = vi.spyOn(Buffer, "from");
    try {
      needlesFor(TOKEN_LF);

      const calls = spy.mock.calls as unknown[][];
      const results = spy.mock.results as { type: string; value: unknown }[];
      const buffers = calls.flatMap((call, i) =>
        call[1] === "utf8" ? [results[i]?.value as Buffer] : [],
      );
      expect(buffers.map((buffer) => buffer.length)).toEqual([TOKEN_LF.length, TOKEN_LINE.length]);
      for (const buffer of buffers) expect(allZero(buffer)).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });
});
