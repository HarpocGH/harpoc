import { describe, expect, it } from "vitest";
import { ESCAPED_CLASS } from "../__fixtures__/escaped-class.js";
import { escapeForTerminal, jsonForTerminal, jsonTextForTerminal } from "./terminal-escape.js";

const hex = (code: number, width: number): string => code.toString(16).padStart(width, "0");
const codes = (...ranges: [number, number][]): [string, number][] =>
  ranges.flatMap(([from, to]) =>
    Array.from({ length: to - from + 1 }, (_, i): [string, number] => [
      hex(from + i, 4).toUpperCase(),
      from + i,
    ]),
  );

describe("escapeForTerminal", () => {
  it.each(codes([0x00, 0x08], [0x0b, 0x0c], [0x0e, 0x1f]))(
    "shows the C0 control U+%s as \\xHH",
    (_label, code) => {
      expect(escapeForTerminal(`a${String.fromCharCode(code)}b`)).toBe(`a\\x${hex(code, 2)}b`);
    },
  );

  it("shows TAB as \\t, CR as \\r and ESC as \\x1b", () => {
    expect(escapeForTerminal("a\tb\rc\u001b[2Kd")).toBe("a\\tb\\rc\\x1b[2Kd");
  });

  it("keeps LF a line break", () => {
    expect(escapeForTerminal("a\nb\n")).toBe("a\nb\n");
  });

  it("escapes the line feed where it is asked to", () => {
    expect(escapeForTerminal("a\nb", { lineFeed: "escape" })).toBe("a\\nb");
    expect(escapeForTerminal("a\nb", { lineFeed: "keep" })).toBe("a\nb");
  });

  it.each(codes([0x7f, 0x9f]))("shows DEL and the C1 control U+%s as \\xHH", (_label, code) => {
    expect(escapeForTerminal(`a${String.fromCharCode(code)}b`)).toBe(`a\\x${hex(code, 2)}b`);
  });

  it.each(
    codes(
      [0x00ad, 0x00ad],
      [0x061c, 0x061c],
      [0x180e, 0x180e],
      [0x200b, 0x200f],
      [0x202a, 0x202e],
      [0x2060, 0x2064],
      [0x2066, 0x206f],
      [0x2028, 0x2029],
      [0xfeff, 0xfeff],
    ),
  )("shows the format character or line separator U+%s as \\uXXXX", (_label, code) => {
    expect(escapeForTerminal(`a${String.fromCharCode(code)}b`)).toBe(`a\\u${hex(code, 4)}b`);
  });

  it.each(codes([0x110bd, 0x110bd], [0x1d173, 0x1d17a], [0xe0001, 0xe0001], [0xe0020, 0xe007f]))(
    "shows the format character U+%s, above U+FFFF, as \\u{…}",
    (_label, code) => {
      expect(escapeForTerminal(`a${String.fromCodePoint(code)}b`)).toBe(
        `a\\u{${code.toString(16)}}b`,
      );
    },
  );

  it.each(
    codes(
      [0x00a0, 0x00a0],
      [0x1680, 0x1680],
      [0x2000, 0x200a],
      [0x202f, 0x202f],
      [0x205f, 0x205f],
      [0x3000, 0x3000],
      [0xe000, 0xe000],
      [0x2065, 0x2065],
      [0xfefe, 0xfefe],
      [0xf0000, 0xf0000],
    ),
  )(
    "shows a space separator but the space, a private-use and an unassigned code point as an escape: U+%s",
    (_label, code) => {
      const escape = code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${hex(code, 4)}`;
      expect(escapeForTerminal(`a ${String.fromCodePoint(code)} b`)).toBe(`a ${escape} b`);
    },
  );

  it("shows an unpaired surrogate as an escape", () => {
    expect(escapeForTerminal("a\ud800b")).toBe("a\\ud800b");
    expect(escapeForTerminal("😀")).toBe("😀");
  });

  it.each(
    codes(
      [0x034f, 0x034f],
      [0x115f, 0x1160],
      [0x17b4, 0x17b4],
      [0x180b, 0x180b],
      [0x2800, 0x2800],
      [0x3164, 0x3164],
      [0xfe0f, 0xfe0f],
      [0xffa0, 0xffa0],
      [0xe0100, 0xe0100],
    ),
  )(
    "shows the default-ignorable code point or the Braille blank U+%s, which render blank, as an escape",
    (_label, code) => {
      const escape = code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${hex(code, 4)}`;
      expect(escapeForTerminal(`a${String.fromCodePoint(code)}b`)).toBe(`a${escape}b`);
    },
  );

  it("escapes by class: no code point of an escaped class but LF and the space is shown raw, the runtime's default-ignorable table included", () => {
    const raw: string[] = [];
    let judged = 0;
    for (let code = 0; code <= 0x10ffff; code++) {
      const char = String.fromCodePoint(code);
      if (char === "\n" || !ESCAPED_CLASS.test(char)) continue;
      judged += 1;
      const shown = escapeForTerminal(char);
      if (!/^\\(?:[tr]|x[0-9a-f]{2}|u[0-9a-f]{4}|u\{[0-9a-f]{5,6}\})$/.test(shown)) {
        raw.push(`U+${hex(code, 4).toUpperCase()}`);
      }
    }
    expect({ count: raw.length, first: raw.slice(0, 16) }).toEqual({ count: 0, first: [] });
    expect(judged).toBeGreaterThan(200);
  });

  it("doubles a backslash, so an escape it prints is never the text's own", () => {
    expect(escapeForTerminal("C:\\data\\x1b")).toBe("C:\\\\data\\\\x1b");
    expect(escapeForTerminal("\\\u001b")).toBe("\\\\\\x1b");
  });

  it("leaves every other character as it is, the escaped ranges' neighbours included", () => {
    const plain = " ~\u00e9\u00fc\u2010\u2027\uff01😀{{secret://bot-token}}\"'`$";
    expect(escapeForTerminal(plain)).toBe(plain);
  });

  it.each([
    ["a ", "a\\u0020"],
    ["a  ", "a \\u0020"],
    [" ", "\\u0020"],
    ["a \nb", "a\\u0020\nb"],
    ["a  \nb \n", "a \\u0020\nb\\u0020\n"],
    ["a b\n", "a b\n"],
    ["a \u3164", "a \\u3164"],
    ["a \r\n", "a \\r\n"],
  ])(
    "writes a space that ends the text or a line whose line feed it keeps as \\u0020: %j",
    (text, shown) => {
      expect(escapeForTerminal(text)).toBe(shown);
    },
  );

  it("writes the space before an escaped line feed as it is, and the text's last space as \\u0020", () => {
    expect(escapeForTerminal("a \nb", { lineFeed: "escape" })).toBe("a \\nb");
    expect(escapeForTerminal("a \nb ", { lineFeed: "escape" })).toBe("a \\nb\\u0020");
  });

  it("leaves a backslash single where it is asked to, every other escape as before", () => {
    expect(escapeForTerminal("\\\\server\\share\\dir", { backslash: "keep" })).toBe(
      "\\\\server\\share\\dir",
    );
    expect(
      escapeForTerminal("C:\\x\u001b[2K\u202e\nd ", { lineFeed: "escape", backslash: "keep" }),
    ).toBe("C:\\x\\x1b[2K\\u202e\\nd\\u0020");
  });

  it.each([
    ["/etc/\u0430pp/x", "/etc/\\u0430pp/x"],
    ["/srv/\u{1d159}/\u00e9", "/srv/\\u{1d159}/\\u00e9"],
    ["/srv/a\\b ", "/srv/a\\\\b\\u0020"],
    ["/srv/my\u00a0env\u3164", "/srv/my\\u00a0env\\u3164"],
    [" ~!/{}", " ~!/{}"],
  ])(
    "writes every code point outside U+0020 to U+007E as an escape where it is asked to: %j",
    (text, shown) => {
      expect(escapeForTerminal(text, { nonAscii: "escape" })).toBe(shown);
    },
  );

  it("an escaped text passes the text printers' escape a second time byte for byte", () => {
    const printed = { lineFeed: "escape", backslash: "keep" } as const;
    const text = "C:\\x \u001b[31m\u202e\u0085\u3164\u2800\ufe0f\u0430\ud800\nend ";

    const once = escapeForTerminal(text, printed);

    expect(once).toBe("C:\\x \\x1b[31m\\u202e\\x85\\u3164\\u2800\\ufe0f\u0430\\ud800\\nend\\u0020");
    expect(escapeForTerminal(once, printed)).toBe(once);
    expect(escapeForTerminal(once, { backslash: "keep" })).toBe(once);
  });
});

describe("jsonForTerminal", () => {
  const DATA = {
    p: "a\u00a0b",
    q: "\u202e",
    r: "\u{f0000}",
    s: "\u0085",
    t: "x\\u00a0y\u00a0",
    u: "😀 é",
    v: "\u2065",
    w: "\ud800",
    x: "\u2028\u2029",
    y: codes(
      [0x1680, 0x1680],
      [0x2000, 0x200a],
      [0x202f, 0x202f],
      [0x205f, 0x205f],
      [0x3000, 0x3000],
    )
      .map(([, code]) => String.fromCodePoint(code))
      .join(""),
    z: "\u034f\u115f\u1160\u17b4\u180b\u2800\u3164\ufe0f\uffa0\u{e0100}",
    e: "\u001b[2K\u202e\nC:\\x \u0430",
  };

  it("writes every code point of the escaped classes as a JSON escape, and the JSON parses back to the same value", () => {
    const out = jsonForTerminal(DATA);
    expect(ESCAPED_CLASS.test(out.replaceAll("\n", ""))).toBe(false);
    expect(JSON.parse(out)).toStrictEqual(DATA);
    expect(out).toContain(
      "\\u034f\\u115f\\u1160\\u17b4\\u180b\\u2800\\u3164\\ufe0f\\uffa0\\udb40\\udd00",
    );
    expect(out).toContain('"\\u001b[2K\\u202e\\nC:\\\\x \u0430"');
    expect(out).toContain("a\\u00a0b");
    expect(out).toContain("\\udb80\\udc00");
    expect(out).toContain("x\\\\u00a0y\\u00a0");
    expect(out).toContain("😀 é");
    expect(out).toContain("\\u2065");
    expect(out).toContain("\\ud800");
    expect(out).toContain("\\u2028\\u2029");
  });

  it("writes JSON without such a code point as JSON.stringify writes it", () => {
    const data = { a: [1, "x"], b: null };
    expect(jsonForTerminal(data)).toBe(JSON.stringify(data, null, 2));
  });
});

describe("jsonTextForTerminal", () => {
  it("escapes in a JSON text what JSON leaves raw and doubles no backslash: the text parses back to the same value", () => {
    const value = ["\u202e", 'a"b\\c', "\u0085\u00a0", "\ud800", "\u001b"];

    const text = jsonTextForTerminal(JSON.stringify(value));

    expect(text).toBe('["\\u202e","a\\"b\\\\c","\\u0085\\u00a0","\\ud800","\\u001b"]');
    expect(JSON.parse(text)).toStrictEqual(value);
  });

  it("an escaped JSON text passes the escape a second time byte for byte", () => {
    const once = jsonTextForTerminal(JSON.stringify(["\u202e\u3164\u2800\ufe0f", "C:\\x\n\u0430"]));

    expect(once).toBe('["\\u202e\\u3164\\u2800\\ufe0f","C:\\\\x\\n\u0430"]');
    expect(jsonTextForTerminal(once)).toBe(once);
  });
});
