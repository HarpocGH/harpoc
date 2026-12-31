import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { expectAbsent } from "@harpoc/test-utils";
import { applyInjectionConfig } from "./http-injector.js";
import {
  needlesFor,
  redactCapped,
  redactValues,
  redactionReach,
  spansOf,
} from "./output-sanitizer.js";

const R = "[REDACTED]";
const SENT_APART = "p@ss w(o)rd!~x";
const SENT_APART_FORM = "p%40ss+w%28o%29rd%21%7Ex";
const LINED = "fake one!\nfake two\n";
const TAB_LED = "n\t x";
const UNESCAPED_LEFT = "A\\uz";
const UNESCAPED_RIGHT = "B\\uy";
const NUMBER_FORM_VALUE = "1e 5";
const TWO_LINES = "t\n(z)";
const COMPLETED = "as[";
const NEIGHBOUR = "+p";
const SWALLOWING = "s p";
const ALL_ESCAPED = "~!'()~!'()~";

/** What the injector writes behind the parameter's `=`, read from the URL it hands on. */
function sent(value: string): string {
  const { url } = applyInjectionConfig(
    new URL("http://127.0.0.1/"),
    {},
    { type: "query", query_param: "k" },
    new Uint8Array(Buffer.from(value, "utf8")),
  );
  return url.slice(url.indexOf("?k=") + 3);
}

const nested = (value: string): string => JSON.stringify(JSON.stringify({ k: value }));
const webhook = (value: string): string =>
  JSON.stringify({ data: JSON.stringify({ url: `/r?k=${sent(value)}`, ok: true }) });

describe("needlesFor — the form a `query` injection writes", () => {
  it("is one needle beside the list where it differs, and none where the list holds it: over every printable ASCII character", () => {
    const wrong: number[] = [];
    let apart = "";
    for (let code = 32; code < 127; code++) {
      const value = `a${String.fromCharCode(code)}b`;
      const { forms, lineEnds, query } = needlesFor(value);
      const written = sent(value);
      const expected = forms.includes(written) ? [] : [written];
      if (expected.length > 0) apart += value[1] as string;
      if (query.length !== expected.length || query[0] !== expected[0]) wrong.push(code);
      if (lineEnds.length !== 0) wrong.push(code);
    }
    expect(wrong).toEqual([]);
    expect(apart).toBe(" !'()~");
  });

  it("is none for a value outside ASCII, which both forms spell alike", () => {
    expect(needlesFor("p\u00e4ss-\u20ac-\u{1f511}").query.length).toBe(0);
  });

  it("is one for a value that holds line ends: of the value as sent, in none of their other spellings", () => {
    const { forms, lineEnds, query } = needlesFor(LINED);
    expect(query.length).toBe(1);
    expect(query[0] === sent(LINED)).toBe(true);
    expect([...forms, ...lineEnds].filter((form) => form === query[0]).length).toBe(0);
    expect(lineEnds.filter((form) => form === sent(LINED.slice(0, -1))).length).toBe(0);
  });

  it("is no needle for the empty value: a scan for an empty needle would not end", () => {
    // vitest cannot stop a synchronous loop, node:vm's timeout can.
    const spans = runInNewContext(
      "scan()",
      { scan: () => spansOf("abc", [needlesFor("")]).length },
      { timeout: 250 },
    ) as number;
    expect(spans).toBe(0);
  });

  it("counts in a capture's slack: six times its length where it is the longest", () => {
    expect(redactionReach([ALL_ESCAPED])).toBe(6 * 3 * ALL_ESCAPED.length);
  });
});

describe("redactValues — the form a `query` injection writes", () => {
  it("is redacted in a request line that is echoed, whole and as one marker", () => {
    expect(sent(SENT_APART)).toBe(SENT_APART_FORM);
    const out = redactValues(`GET /r?k=${SENT_APART_FORM}&n=1 HTTP/1.1`, [SENT_APART]);

    expectAbsent(out, SENT_APART_FORM);
    expect(out).toBe(`GET /r?k=${R}&n=1 HTTP/1.1`);
  });

  it("is redacted in a document carried as a string", () => {
    const out = redactValues(webhook(SENT_APART), [SENT_APART]);

    expectAbsent(out, SENT_APART_FORM);
    expect(out).toBe(JSON.stringify({ data: JSON.stringify({ url: `/r?k=${R}`, ok: true }) }));
  });

  it("is redacted where every character of it is written \\uXXXX", () => {
    const spelled = Array.from(
      SENT_APART_FORM,
      (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
    ).join("");
    expect(redactValues(`{"q":"${spelled}"}`, [SENT_APART])).toBe(`{"q":"${R}"}`);
  });

  it("is redacted in a document's key, one escape layer deeper than the key's own", () => {
    const inside = SENT_APART_FORM.replace("%40", "\\u002540");
    const out = redactValues(JSON.stringify({ [`k=${inside}`]: 1 }), [SENT_APART]);
    expect(out).toBe(JSON.stringify({ [`k=${R}`]: 1 }));
  });

  it("across a capture's cap leaves one marker and nothing behind it", () => {
    const full = `k=${SENT_APART_FORM}&n=1`;
    const head = full.slice(0, 12);
    expect(redactCapped(head, full, [SENT_APART])).toBe(`k=${R}`);
  });
});

describe("redactValues — a marker for the query form costs no mark the other forms give", () => {
  const STOPPED: [string, string, string[], string][] = [
    [
      "it stands behind a backslash that reads as an escape with its first character",
      `{"a":"${TAB_LED}","b":"\\${sent(TAB_LED)}","c":${nested(TAB_LED)}}`,
      [TAB_LED],
      `{"a":"${R}","b":"\\${R}","c":${nested(R)}}`,
    ],
    [
      "it is a JSON number beside two values whose markers make the document parse",
      `{"a":"${UNESCAPED_LEFT}","b":"${UNESCAPED_RIGHT}","n":${sent(NUMBER_FORM_VALUE)},"d":${nested(UNESCAPED_RIGHT)}}`,
      [UNESCAPED_LEFT, UNESCAPED_RIGHT, NUMBER_FORM_VALUE],
      `{"a":"${R}","b":"${R}","n":${R},"d":${nested(R)}}`,
    ],
    [
      "the marker of a line-end spelling makes the document parse, and it stands behind such a backslash",
      `{"a":"${TWO_LINES.replace("\n", "\r\n")}","b":"\\${sent(TWO_LINES)}","c":${nested(TWO_LINES)}}`,
      [TWO_LINES],
      `{"a":"${R}","b":"\\${R}","c":${nested(R)}}`,
    ],
  ];

  it.each(STOPPED)(
    "the copy in a document carried as a string is still redacted — %s",
    (_label, text, values, expected) => {
      expect(redactValues(text, values)).toBe(expected);
    },
  );

  it.each(STOPPED)(
    "the same in a capture cut behind the document — %s",
    (_label, text, values, expected) => {
      expect(redactCapped(text, `${text} and its slack`, values)).toBe(expected);
    },
  );

  it("a copy in front of a capture's cap is still redacted where the marker that makes the document parse and the query form both stand behind the cap", () => {
    const front = `{"c":${nested(TAB_LED)}`;
    const full = `${front},"a":"${TAB_LED}","b":"\\${sent(TAB_LED)}"}`;
    expect(redactCapped(front, full, [TAB_LED])).toBe(`{"c":${nested(R)}`);
  });

  it("what a marker completes of another value is still removed where the query form reaches into it", () => {
    expect(sent(SWALLOWING)).toBe(`s${NEIGHBOUR}`);
    const text = `xas${NEIGHBOUR}`;
    expect(redactValues(text, [COMPLETED, NEIGHBOUR])).toBe(`x${R}`);
    expect(redactValues(text, [COMPLETED, NEIGHBOUR, SWALLOWING])).toBe(`x${R}`);
  });

  it("the same where the query form is met in a document's key alone, one escape layer deeper than the key's own", () => {
    const text = JSON.stringify({ "xas\\u002bp": 1 });
    expect(redactValues(text, [COMPLETED, NEIGHBOUR, SWALLOWING])).toBe(`{"x${R}":1}`);
  });
});
