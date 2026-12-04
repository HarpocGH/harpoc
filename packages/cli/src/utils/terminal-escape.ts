const CONTROL_CHARACTER = /\p{Cc}/u;
const HIDDEN_CHARACTER = /[\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}]|(?! )\p{Zs}/u;
const LEFT_RAW_BY_JSON = /[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]|(?! )\p{Zs}/gu;

/**
 * Text another party wrote, for a person to read on a terminal, escaped by class: every control
 * character but LF as `\xHH` (TAB `\t`, CR `\r`); every format character, the line and paragraph
 * separators, every space separator but the space, a private-use or unassigned code point and an
 * unpaired surrogate, which reorder, hide or disguise text, as `\uXXXX`, above U+FFFF as `\u{…}`;
 * a backslash doubled; LF stays a line break unless `lineFeed: "escape"` writes it as `\n`.
 */
export function escapeForTerminal(
  text: string,
  options: { lineFeed?: "keep" | "escape" } = {},
): string {
  let shown = "";
  for (const char of text) {
    const code = char.codePointAt(0) as number;
    if (char === "\\") shown += "\\\\";
    else if (char === "\n") shown += options.lineFeed === "escape" ? "\\n" : char;
    else if (char === "\t") shown += "\\t";
    else if (char === "\r") shown += "\\r";
    else if (CONTROL_CHARACTER.test(char)) {
      shown += `\\x${code.toString(16).padStart(2, "0")}`;
    } else if (HIDDEN_CHARACTER.test(char)) {
      shown +=
        code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${code.toString(16).padStart(4, "0")}`;
    } else shown += char;
  }
  return shown;
}

/**
 * A JSON text for a terminal: every code point of `escapeForTerminal`'s classes that JSON leaves
 * raw (U+007F–U+009F, format characters, the line and paragraph separators, space separators but
 * the space, private-use and unassigned code points) as `\uXXXX` per UTF-16 unit, so the text
 * parses to the same value; no backslash is doubled. JSON escapes the C0 controls and an unpaired
 * surrogate itself.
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
