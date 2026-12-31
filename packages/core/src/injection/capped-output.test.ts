import { describe, expect, it } from "vitest";
import { expectAbsent } from "@harpoc/test-utils";
import { MARKER, capCases, capForms, chunked, type CapForm } from "./__fixtures__/cap-walk.js";
import { TABLE } from "./__fixtures__/redact-cases.js";
import { CappedOutput } from "./capped-output.js";
import { redactValues, redactionReach } from "./output-sanitizer.js";

const WIDE = "Zq7\u20ac\u00fc\u{1f511}9x";
const WIDE_EDGES = "\u20ack3y-p\u00e4ssw\u{1f511}";
const QUOTED = 'k9"Zq7\u20acx';
const LONG = "long-value-0123456789-abcdefgh";
const QUERIED = "p@ss w(o)rd!~x";
const NUMBER_QUERIED = "1e 5";
const LINED = "line-1-Zq7\nline-2-k3y\nline-3-9x\n";
const LINED_CR_LF = "line-1-Zq7\r\nline-2-k3y\r\nline-3-9x\r\n";
const LINED_MIXED = "line-1-Zq7\nline-2-k3y\r\nline-3-9x\n";
const FIRST = "secretA";
const AFFINE = "D]zz";
const BREAKING = 'n"q';
const COMPLETED = "as[";
const RUN_VALUE = "sss\n";
const BOTH_VALUE = "]\n]\n";
const BETWEEN_MARKERS = ']\\"}"[';
const ACROSS_THE_CAP = "}tail";
const INSIDE_LINED = '}"\n';
const JOINING = '","x":"';
const NESTED = 'p"w-Zq7';
const JSON_TOKENS = "1,\n2";
const JOINING_LINED = 'n",\n"x":"';
const TRIMMED_COMPLETED = "abc[\n";
const PLAIN_VALUE = "VALUE9";
const WALK_CAP = 256;

const WALKS = [
  ...[WIDE, WIDE_EDGES].flatMap((value, index) =>
    capForms(value).map((form) => ({
      title: `${form.name} form of value ${String(index + 1)}`,
      value,
      form,
    })),
  ),
  {
    title: "CR LF form of a value with line feeds",
    value: LINED,
    form: capForms(LINED).find((form) => form.name === "CR LF") as CapForm,
  },
  ...capForms(QUERIED)
    .filter((form) => form.name.includes("query"))
    .map((form) => ({
      title: `${form.name} form of value 3`,
      value: QUERIED,
      form,
    })),
];
const LINED_WALKS = [
  { kind: "LF", value: LINED },
  { kind: "CR LF", value: LINED_CR_LF },
  { kind: "mixed line ends", value: LINED_MIXED },
];

const oneLayer = (text: string): string => JSON.stringify(text).slice(1, -1);
const threeLayers = (text: string): string => oneLayer(oneLayer(oneLayer(text)));
const joinedDocument = (joining: string, nested: string, rest: string): string =>
  `{"a":"${oneLayer('{"k":"')}${joining}${oneLayer(`","d":${JSON.stringify(JSON.stringify({ echo: nested }))}}`)}",${rest}}`;

function captured(bytes: Buffer, cap: number, values: readonly string[]): CappedOutput {
  const out = new CappedOutput(cap, redactionReach(values));
  if (bytes.length > 0) out.push(bytes);
  return out;
}

describe("CappedOutput", () => {
  it("keeps output under the cap verbatim and unflagged", () => {
    const out = new CappedOutput(8);
    out.push(Buffer.from("abc"));
    out.push(Buffer.from("def"));
    expect(out.toString()).toBe("abcdef");
    expect(out.truncated).toBe(false);
  });

  it("keeps a chunk that lands exactly on the cap, unflagged", () => {
    const out = new CappedOutput(6);
    out.push(Buffer.from("abcdef"));
    expect(out.toString()).toBe("abcdef");
    expect(out.truncated).toBe(false);
  });

  it("cuts a chunk that straddles the cap at the cap and flags it", () => {
    const out = new CappedOutput(8);
    out.push(Buffer.from("abcde"));
    out.push(Buffer.from("fghij"));
    expect(out.toString()).toBe("abcdefgh");
    expect(out.truncated).toBe(true);
  });

  it("drops every chunk once full and flags it", () => {
    const out = new CappedOutput(4);
    out.push(Buffer.from("abcd"));
    out.push(Buffer.from("efgh"));
    expect(out.toString()).toBe("abcd");
    expect(out.truncated).toBe(true);
  });
});

describe("CappedOutput — a slack behind the cap", () => {
  it("keeps the slack's bytes out of toString()", () => {
    const out = new CappedOutput(4, 3);
    out.push(Buffer.from("abcdefghij"));
    expect(out.toString()).toBe("abcd");
    expect(out.truncated).toBe(true);
  });

  it("is unflagged at exactly the cap and flagged by one byte past it, inside the slack", () => {
    const out = new CappedOutput(4, 8);
    out.push(Buffer.from("abcd"));
    expect(out.truncated).toBe(false);
    out.push(Buffer.from("e"));
    expect(out.truncated).toBe(true);
    expect(out.toString()).toBe("abcd");
  });

  it("holds the cap and the slack and no byte behind them, in one chunk and in many", () => {
    for (const size of [0, 1, 3]) {
      const out = new CappedOutput(4, 3);
      for (const chunk of chunked(Buffer.from("abcdefghij"), size)) out.push(chunk);
      expect(out.redacted(["defg"]).text).toBe(`abc${MARKER}`);
      expect(out.redacted(["defgh"]).text).toBe("abcd");
    }
  });
});

describe("CappedOutput.redacted — a value at the cap", () => {
  it.each(WALKS)(
    "the $title leaves one whole marker and nothing behind it at every offset across the cap, in every chunking",
    ({ value, form }) => {
      const wrong: string[] = [];
      for (const walked of capCases(form, WALK_CAP)) {
        for (const size of [0, 1, 7]) {
          const out = new CappedOutput(WALK_CAP, redactionReach([value]));
          for (const chunk of chunked(walked.bytes, size)) out.push(chunk);
          const got = out.redacted([value]);
          if (got.text !== walked.text || got.changed !== walked.redacted || !out.truncated) {
            wrong.push(`${walked.label}, chunks of ${String(size)}`);
          }
        }
      }
      expect(wrong).toEqual([]);
    },
  );

  it.each(LINED_WALKS)(
    "every line-end form of a value stored with $kind leaves one whole marker and nothing behind it at every offset across the cap, in every chunking",
    ({ value }) => {
      const forms = capForms(value).filter((form) => form.lineEnd === true);
      const wrong: string[] = [];
      for (const form of forms) {
        for (const walked of capCases(form, WALK_CAP)) {
          for (const size of [0, 1, 7]) {
            const out = new CappedOutput(WALK_CAP, redactionReach([value]));
            for (const chunk of chunked(walked.bytes, size)) out.push(chunk);
            const got = out.redacted([value]);
            if (got.text !== walked.text || got.changed !== walked.redacted || !out.truncated) {
              wrong.push(`${walked.label}, chunks of ${String(size)}`);
            }
          }
        }
      }
      expect(forms.length).toBeGreaterThan(5);
      expect(wrong).toEqual([]);
    },
  );

  it.each(["R", "RED", "ACT", "ED]x1", "x1[RE"])(
    "a value that is a piece of the marker (%s) reads the same at every offset across the cap",
    (piece) => {
      const wrong: string[] = [];
      for (const walked of capCases({ name: "raw", text: piece }, WALK_CAP)) {
        const got = captured(walked.bytes, WALK_CAP, [piece]).redacted([piece]);
        if (got.text !== walked.text || got.changed !== walked.redacted) wrong.push(walked.label);
      }
      expect(wrong).toEqual([]);
    },
  );

  it("returns the first bytes as they decode where nothing is redacted, one U+FFFD for a character the cap cuts at any of its bytes", () => {
    for (const cut of ["\u20ac", "\u00fc", "\u{1f511}"]) {
      for (let kept = 1; kept < Buffer.byteLength(cut, "utf8"); kept++) {
        const out = captured(Buffer.from(`ab${cut}${WIDE}cd`, "utf8"), 2 + kept, [WIDE]);
        const got = out.redacted([WIDE]);
        expectAbsent(out.toString(), WIDE.slice(0, 3), "the capture's text");
        expectAbsent(got.text, WIDE.slice(0, 3), "the redacted text");
        expect(out.toString()).toBe("ab\ufffd");
        expect(got).toEqual({ text: "ab\ufffd", changed: false });
      }
    }
  });

  it("keeps the U+FFFD of a character the cap cuts right behind a value, at any of its bytes", () => {
    for (const cut of ["\u20ac", "\u00fc", "\u{1f511}"]) {
      for (let kept = 1; kept < Buffer.byteLength(cut, "utf8"); kept++) {
        const cap = Buffer.byteLength(WIDE, "utf8") + kept;
        const got = captured(Buffer.from(`${WIDE}${cut}tail`, "utf8"), cap, [WIDE]).redacted([
          WIDE,
        ]);
        expectAbsent(got.text, WIDE.slice(0, 3), "the capture");
        expect(got).toEqual({ text: `${MARKER}\ufffd`, changed: true });
      }
    }
  });

  it("a value wholly behind the cap is not flagged, and one in front of it is", () => {
    const behind = captured(Buffer.from(`abcd${WIDE}`, "utf8"), 4, [WIDE]).redacted([WIDE]);
    expectAbsent(behind.text, WIDE.slice(0, 3), "the capture");
    expect(behind).toEqual({ text: "abcd", changed: false });
    const front = captured(Buffer.from(`${WIDE}abcd${WIDE}`, "utf8"), 18, [WIDE]).redacted([WIDE]);
    expectAbsent(front.text, WIDE.slice(0, 3), "the capture");
    expect(front).toEqual({ text: `${MARKER}abcd`, changed: true });
  });

  it("a value in front of the cap lets in no byte from behind it, where the slack ends inside a value", () => {
    const cap = 1024;
    const slack = redactionReach([LONG]);
    const repeated = `${LONG}-`.repeat(20);
    const filler = "f".repeat(cap - repeated.length);
    const out = new CappedOutput(cap, slack);
    out.push(Buffer.from(repeated + filler + "b".repeat(slack - 10) + LONG, "utf8"));
    const got = out.redacted([LONG]);
    expectAbsent(got.text, LONG.slice(0, 10), "the capture");
    expect(got.text).toBe(`${MARKER}-`.repeat(20) + filler);
    expect(got.changed).toBe(true);
  });

  it("a document that ends at the cap is still read as one", () => {
    const doc = JSON.stringify({ data: JSON.stringify({ token: QUOTED }) });
    const out = captured(Buffer.from(`${doc}\n{"next":1}`, "utf8"), Buffer.byteLength(doc), [
      QUOTED,
    ]);
    const got = out.redacted([QUOTED]);
    expectAbsent(got.text, QUOTED.slice(3), "the document");
    expect(got.text).toBe(JSON.stringify({ data: JSON.stringify({ token: MARKER }) }));
    expect(got.changed).toBe(true);
  });

  it("a document that ends at the cap and that a written marker breaks is redacted as an untruncated capture of it", () => {
    const doc = `{"a":"x\\n\\"q","b":${JSON.stringify(JSON.stringify({ k: BREAKING }))}}`;
    const out = captured(Buffer.from(`${doc}\nbehind`, "utf8"), Buffer.byteLength(doc), [BREAKING]);
    const got = out.redacted([BREAKING]);
    expect(got.text).toBe(`{"a":"x\\${MARKER}","b":"{\\"k\\":\\"${MARKER}\\"}"}`);
    expect(got.text).toBe(redactValues(doc, [BREAKING]));
  });

  it("a value that a written marker completes is redacted as in an untruncated capture", () => {
    const values = [FIRST, AFFINE];
    const text = `..${FIRST}zz${",".repeat(40)}`;
    const got = captured(Buffer.from(text, "utf8"), 32, values).redacted(values);
    expectAbsent(got.text, FIRST, "the capture");
    expect(got).toEqual({ text: `..${MARKER}${",".repeat(21)}`, changed: true });
    expect(got.text).toBe(redactValues(text.slice(0, 32), values));
  });

  it.each([
    {
      title: "two values",
      values: [COMPLETED, RUN_VALUE],
      text: `..xassss\n${",".repeat(40)}`,
      redacted: `..x${MARKER}`,
    },
    {
      title: "one value that is both",
      values: [BOTH_VALUE],
      text: `..]\n]\n\n]\n]${",".repeat(40)}`,
      redacted: `..${MARKER}`,
    },
  ])(
    "a value that a marker completes beside a value with a line end is redacted as in an untruncated capture, and of what the forms alone remove — $title",
    ({ values, text, redacted }) => {
      const got = captured(Buffer.from(text, "utf8"), 32, values).redacted(values);
      expect(got).toEqual({
        text: `${redacted}${",".repeat(32 - (text.length - 40))}`,
        changed: true,
      });
      expect(got.text).toBe(redactValues(text.slice(0, 32), values));
    },
  );

  it.each([
    {
      title: "three values",
      values: [JOINING, NESTED, JSON_TOKENS],
      nested: NESTED,
      doc: joinedDocument(JOINING, NESTED, `"b":[1,\r\n2]`),
      rest: `"b":[${MARKER}]`,
    },
    {
      title: "two values, the joining one nested",
      values: [JOINING, JSON_TOKENS],
      nested: JOINING,
      doc: joinedDocument(JOINING, JOINING, `"b":[1,\r\n2]`),
      rest: `"b":[${MARKER}]`,
    },
    {
      title: "one value that joins and holds a LF",
      values: [JOINING_LINED],
      nested: JOINING_LINED,
      doc: joinedDocument(
        JOINING_LINED,
        JOINING_LINED,
        `"b":"x\\${oneLayer(JOINING_LINED.replace("\n", "\r\n"))}"`,
      ),
      rest: `"b":"x\\${MARKER}"`,
    },
  ])(
    "a nested value that the capture's second application reaches is still redacted where a line-end spelling's marker stops that application, no value of the list completed by a marker — $title",
    ({ values, nested, doc, rest }) => {
      const head = `${doc}${"\n".repeat(8)}`;
      const got = captured(
        Buffer.from(`${head}${"tail-behind-the-cap,".repeat(4)}`, "utf8"),
        Buffer.byteLength(head, "utf8"),
        values,
      ).redacted(values);
      const joined = `{"k":"${MARKER}","d":${JSON.stringify(JSON.stringify({ echo: MARKER }))}}`;
      expectAbsent(got.text, threeLayers(nested), "the document two strings are joined into");
      expect(got).toEqual({
        text: `{"a":"${oneLayer(joined)}",${rest}}${"\n".repeat(8)}`,
        changed: true,
      });
    },
  );

  it("a nested value that the capture's second application reaches is still redacted where the marker of a query form stops that application", () => {
    const head = `${joinedDocument(JOINING, NESTED, '"b":1e+5')}${"\n".repeat(8)}`;
    const values = [JOINING, NESTED, NUMBER_QUERIED];
    const got = captured(
      Buffer.from(`${head}${"tail-behind-the-cap,".repeat(4)}`, "utf8"),
      Buffer.byteLength(head, "utf8"),
      values,
    ).redacted(values);
    const joined = `{"k":"${MARKER}","d":${JSON.stringify(JSON.stringify({ echo: MARKER }))}}`;
    expectAbsent(got.text, threeLayers(NESTED), "the document two strings are joined into");
    expect(got).toEqual({
      text: `{"a":"${oneLayer(joined)}","b":${MARKER}}${"\n".repeat(8)}`,
      changed: true,
    });
  });

  it("a value whose form without its final line end a marker completes is redacted across the cap as in an untruncated capture", () => {
    const values = [TRIMMED_COMPLETED, PLAIN_VALUE];
    const text = `..qqabc${PLAIN_VALUE}${",".repeat(40)}`;
    const got = captured(Buffer.from(text, "utf8"), 32, values).redacted(values);
    expectAbsent(got.text, PLAIN_VALUE, "the capture");
    expect(got.text).toBe(redactValues(text.slice(0, 32), values));
    expect(got).toEqual({ text: `..qq${MARKER}${",".repeat(19)}`, changed: true });
  });

  it("a completion between a marker of the capture's text and one of its slack is redacted as the forms alone redact the capture", () => {
    const doc = `{"a":${JSON.stringify(JSON.stringify({ k: QUOTED }))}}`;
    const values = [BETWEEN_MARKERS, QUOTED, ACROSS_THE_CAP, INSIDE_LINED];
    const got = captured(
      Buffer.from(`${doc}tail${",".repeat(40)}`, "utf8"),
      Buffer.byteLength(doc, "utf8"),
      values,
    ).redacted(values);
    expectAbsent(got.text, QUOTED.slice(3), "the capture");
    expect(got).toEqual({ text: `{"a":"{\\"k\\":\\"${MARKER}`, changed: true });
  });

  it.each([0, 1])(
    "an untruncated capture reads as redactValues reads its text, the cap %i bytes behind its end",
    (room) => {
      const wrong: string[] = [];
      for (const row of TABLE) {
        const bytes = Buffer.from(row.text, "utf8");
        const out = captured(bytes, bytes.length + room, row.values);
        const text = redactValues(out.toString(), row.values);
        const got = out.redacted(row.values);
        if (out.truncated || got.text !== text || got.changed !== (text !== out.toString())) {
          wrong.push(row.name);
        }
      }
      expect(wrong).toEqual([]);
    },
  );
});
