const CONTROL_CHARACTER = /\p{Cc}/u;
const HIDDEN_CHARACTER =
  /[\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/u;
const LEFT_RAW_BY_JSON =
  /[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/gu;

/**
 * Text another party wrote, for a person to read on a terminal, escaped by class: every control
 * character but LF as `\xHH` (TAB `\t`, CR `\r`); every format character, the line and paragraph
 * separators, every space separator but the space, a private-use or unassigned code point, every
 * default-ignorable code point, U+2800 and an unpaired surrogate, which reorder, hide or disguise
 * text, as `\uXXXX`, above U+FFFF as `\u{…}`; a space that ends the text, or a line whose LF it
 * keeps, as `\u0020`; a backslash doubled unless `backslash: "keep"`; LF stays a line break unless
 * `lineFeed: "escape"` writes it as `\n`; `nonAscii: "escape"` writes every other code point
 * outside U+0020–U+007E as `\uXXXX` too.
 */
export function escapeForTerminal(
  text: string,
  options: {
    lineFeed?: "keep" | "escape";
    backslash?: "double" | "keep";
    nonAscii?: "keep" | "escape";
  } = {},
): string {
  const chars = Array.from(text);
  let shown = "";
  for (const [i, char] of chars.entries()) {
    const code = char.codePointAt(0) as number;
    if (char === "\\") shown += options.backslash === "keep" ? char : "\\\\";
    else if (char === "\n") shown += options.lineFeed === "escape" ? "\\n" : char;
    else if (char === "\t") shown += "\\t";
    else if (char === "\r") shown += "\\r";
    else if (CONTROL_CHARACTER.test(char)) {
      shown += `\\x${code.toString(16).padStart(2, "0")}`;
    } else if (HIDDEN_CHARACTER.test(char) || (options.nonAscii === "escape" && code > 0x7e)) {
      shown +=
        code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${code.toString(16).padStart(4, "0")}`;
    } else if (
      char === " " &&
      (i === chars.length - 1 || (chars[i + 1] === "\n" && options.lineFeed !== "escape"))
    ) {
      shown += "\\u0020";
    } else shown += char;
  }
  return shown;
}

/**
 * A JSON text for a terminal: every code point of `escapeForTerminal`'s classes that JSON leaves
 * raw (U+007F–U+009F, format characters, the line and paragraph separators, space separators but
 * the space, private-use and unassigned code points, default-ignorable code points and U+2800) as
 * `\uXXXX` per UTF-16 unit, so the text parses to the same value; no backslash is doubled. JSON
 * escapes the C0 controls and an unpaired surrogate itself.
 */
export function jsonTextForTerminal(json: string): string {
  return json.replace(LEFT_RAW_BY_JSON, (char) =>
    Array.from(
      { length: char.length },
      (_, i) => `\\u${char.charCodeAt(i).toString(16).padStart(4, "0")}`,
    ).join(""),
  );
}

/** `JSON.stringify(data, null, 2)` for a terminal, through `jsonTextForTerminal`. */
export function jsonForTerminal(data: Record<string, unknown>): string {
  return jsonTextForTerminal(JSON.stringify(data, null, 2));
}
