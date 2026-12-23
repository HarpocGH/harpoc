import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { ESCAPED_CLASS } from "../__fixtures__/escaped-class.js";
import {
  printTable,
  printJson,
  printRecord,
  printSuccess,
  handleError,
  fatalText,
  formatTimestamp,
} from "./output.js";

const MARKER = "zq-foreign-text-marker";
/** Outside text a printer meets: ESC, a format character, a line feed, a backslash, a letter of another script. */
const OUTSIDE = "a\u001b[2Kb\u202ec\nC:\\x \u0430";
/** OUTSIDE as the text printers show it: one line, the backslash single, the letter as it is. */
const OUTSIDE_SHOWN = "a\\x1b[2Kb\\u202ec\\nC:\\x \u0430";

let consoleOutput: string[];
let consoleErrorOutput: string[];

beforeEach(() => {
  consoleOutput = [];
  consoleErrorOutput = [];
  vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    consoleOutput.push(args.map(String).join(" "));
  });
  vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
    consoleErrorOutput.push(args.map(String).join(" "));
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("printTable", () => {
  it("prints a table with headers and rows", () => {
    printTable([
      { Name: "foo", Type: "api_key" },
      { Name: "bar-baz", Type: "certificate" },
    ]);
    expect(consoleOutput[0]).toContain("Name");
    expect(consoleOutput[0]).toContain("Type");
    // Separator line
    expect(consoleOutput[1]).toMatch(/^-+/);
    // Data rows
    expect(consoleOutput[2]).toContain("foo");
    expect(consoleOutput[3]).toContain("bar-baz");
  });

  it("prints 'No results.' for empty array", () => {
    printTable([]);
    expect(consoleOutput[0]).toBe("No results.");
  });

  it("escapes a cell: ESC, a format character and a line feed as escapes, one line a row, the width the escaped cell's", () => {
    printTable([
      { Name: OUTSIDE, Type: "x" },
      { Name: "b", Type: "y" },
    ]);

    const width = OUTSIDE_SHOWN.length;
    expect(consoleOutput).toEqual([
      `${"Name".padEnd(width)}  Type`,
      `${"-".repeat(width)}  ----`,
      `${OUTSIDE_SHOWN}  x   `,
      `${"b".padEnd(width)}  y   `,
    ]);
  });

  it("prints a cell escaped once as it is: the second pass changes no byte", () => {
    printTable([{ Detail: OUTSIDE_SHOWN }]);

    expect(consoleOutput[2]).toBe(OUTSIDE_SHOWN);
  });
});

describe("printJson", () => {
  it("prints JSON to stdout", () => {
    printJson({ key: "value" });
    expect(consoleOutput[0]).toBe(JSON.stringify({ key: "value" }, null, 2));
  });

  it("writes what JSON leaves raw as JSON escapes, and the text parses back to the value handed in", () => {
    const value = { command: `${OUTSIDE}\u0085\u3164\u2800\ufe0f`, list: [OUTSIDE, 1, null] };

    printJson(value);

    const [printed = ""] = consoleOutput;
    expect(consoleOutput).toHaveLength(1);
    expect(ESCAPED_CLASS.test(printed.replaceAll("\n", ""))).toBe(false);
    expect(printed).toContain(
      '"command": "a\\u001b[2Kb\\u202ec\\nC:\\\\x \u0430\\u0085\\u3164\\u2800\\ufe0f"',
    );
    expect(JSON.parse(printed)).toStrictEqual(value);
  });

  it("prints undefined for a value JSON writes nothing for, as console.log does", () => {
    printJson(undefined);
    expect(consoleOutput).toEqual(["undefined"]);
  });
});

describe("printRecord", () => {
  it("prints key-value pairs aligned", () => {
    printRecord({ Name: "test", Status: "active" });
    expect(consoleOutput.length).toBe(2);
    expect(consoleOutput[0]).toContain("Name");
    expect(consoleOutput[0]).toContain("test");
    expect(consoleOutput[1]).toContain("Status");
    expect(consoleOutput[1]).toContain("active");
  });

  it("escapes a value: a multi-line subject stays one line and forges no record line", () => {
    printRecord({ Subject: "C=US\nO=Org\nCN=x", Note: OUTSIDE });

    expect(consoleOutput).toEqual(["Subject  C=US\\nO=Org\\nCN=x", `Note     ${OUTSIDE_SHOWN}`]);
  });
});

describe("printSuccess", () => {
  it("escapes the message after OK:", () => {
    printSuccess(OUTSIDE);
    expect(consoleErrorOutput).toEqual([`OK: ${OUTSIDE_SHOWN}`]);
  });
});

describe("fatalText", () => {
  it("is a VaultError's message escaped, one line", () => {
    expect(fatalText(new VaultError(ErrorCode.INTERNAL_ERROR, OUTSIDE))).toBe(OUTSIDE_SHOWN);
  });

  it("is the fixed text for any other error, never its message", () => {
    const text = fatalText(new Error(MARKER));
    expectAbsent(text, MARKER, "the Fatal: text");
    expect(text).toBe("the process failed unexpectedly");
  });
});

describe("handleError", () => {
  it("formats VAULT_LOCKED error with hint", () => {
    const exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(VaultError.vaultLocked())).toThrow("process.exit");
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consoleErrorOutput[0]).toContain("Run 'harpoc unlock' first");
  });

  it("formats VAULT_NOT_FOUND error with hint", () => {
    const exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(VaultError.vaultNotFound())).toThrow("process.exit");
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consoleErrorOutput[0]).toContain("Run 'harpoc init'");
  });

  it("formats LOCKOUT_ACTIVE with retry time", () => {
    const exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(VaultError.lockoutActive(30000))).toThrow("process.exit");
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consoleErrorOutput[0]).toContain("30s");
  });

  it("outputs JSON error when json flag is set", () => {
    const exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(VaultError.vaultLocked(), true)).toThrow("process.exit");
    expect(exitSpy).toHaveBeenCalledWith(1);
    const errorStr = consoleErrorOutput[0] ?? "{}";
    const parsed = JSON.parse(errorStr) as { error: string; message: string };
    expect(parsed.error).toBe(ErrorCode.VAULT_LOCKED);
  });

  it("escapes a VaultError's message on the Error: line: one line, a path's backslash single", () => {
    vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(new VaultError(ErrorCode.ACCESS_DENIED, OUTSIDE))).toThrow(
      "process.exit",
    );
    expect(() =>
      handleError(new VaultError(ErrorCode.SECRET_NOT_FOUND, `Secret not found: ${OUTSIDE}`)),
    ).toThrow("process.exit");

    expect(consoleErrorOutput).toEqual([
      `Error: [ACCESS_DENIED] ${OUTSIDE_SHOWN}`,
      `Error: Secret not found: ${OUTSIDE_SHOWN}`,
    ]);
  });

  it("the --json envelope of a VaultError writes what JSON leaves raw as JSON escapes and parses back to its code and message", () => {
    const exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });
    const message = `${OUTSIDE}\u0085\u3164`;

    expect(() => handleError(new VaultError(ErrorCode.ACCESS_DENIED, message), true)).toThrow(
      "process.exit",
    );

    expect(exitSpy.mock.calls).toEqual([[1]]);
    expect(consoleErrorOutput).toEqual([
      '{"error":"ACCESS_DENIED","message":"a\\u001b[2Kb\\u202ec\\nC:\\\\x \u0430\\u0085\\u3164"}',
    ]);
    expect(JSON.parse(consoleErrorOutput[0] ?? "")).toStrictEqual({
      error: ErrorCode.ACCESS_DENIED,
      message,
    });
  });

  it("a plain Error prints the fixed text, never its own message", () => {
    const exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(new Error(MARKER))).toThrow("process.exit");
    expectAbsent(consoleErrorOutput.join("\n"), MARKER, "stderr");
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consoleErrorOutput).toEqual(["Error: the command failed unexpectedly"]);
  });

  it("a plain Error with a listed errno code prints the fixed text and the code", () => {
    vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(Object.assign(new Error(MARKER), { code: "EPIPE" }))).toThrow(
      "process.exit",
    );
    expectAbsent(consoleErrorOutput.join("\n"), MARKER, "stderr");
    expect(consoleErrorOutput).toEqual(["Error: the command failed unexpectedly (EPIPE)"]);
  });

  it("a code off the list is not printed", () => {
    vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(Object.assign(new Error(MARKER), { code: MARKER }))).toThrow(
      "process.exit",
    );
    expectAbsent(consoleErrorOutput.join("\n"), MARKER, "stderr");
    expect(consoleErrorOutput).toEqual(["Error: the command failed unexpectedly"]);
  });

  it("under --json a plain Error is the UNKNOWN envelope with the fixed text", () => {
    vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    expect(() => handleError(new Error(MARKER), true)).toThrow("process.exit");
    expectAbsent(consoleErrorOutput.join("\n"), MARKER, "stderr");
    expect(consoleErrorOutput).toEqual([
      JSON.stringify({ error: "UNKNOWN", message: "the command failed unexpectedly" }),
    ]);
  });

  it.each<[string, () => unknown]>([
    ["a thrown string", () => MARKER],
    ["undefined", () => undefined],
    [
      "an object whose message getter throws",
      () => ({
        get message(): string {
          throw new Error(MARKER);
        },
      }),
    ],
  ])("%s prints the fixed text and the net itself does not throw", (_case, thrown) => {
    vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit");
    });

    let raised: unknown;
    try {
      handleError(thrown());
    } catch (err) {
      raised = err;
    }
    expect((raised as Error).message).toBe("process.exit");
    expectAbsent(consoleErrorOutput.join("\n"), MARKER, "stderr");
    expect(consoleErrorOutput).toEqual(["Error: the command failed unexpectedly"]);

    consoleErrorOutput.length = 0;
    raised = undefined;
    try {
      handleError(thrown(), true);
    } catch (err) {
      raised = err;
    }
    expect((raised as Error).message).toBe("process.exit");
    expect(consoleErrorOutput).toEqual([
      JSON.stringify({ error: "UNKNOWN", message: "the command failed unexpectedly" }),
    ]);
  });
});

describe("formatTimestamp", () => {
  it("formats a millisecond timestamp", () => {
    const result = formatTimestamp(1709251200000);
    expect(result).toMatch(/2024-03-01/);
  });

  it.each([
    [1_709_251_200, "1970-01-20 18:47:31Z"],
    [0, "1970-01-01 00:00:00Z"],
    [-8_640_000_000_001, "1696-03-16 23:59:59Z"],
  ])("reads an early time, %d, as milliseconds", (ts, printed) => {
    expect(formatTimestamp(ts)).toBe(printed);
  });

  it("returns '-' for null", () => {
    expect(formatTimestamp(null)).toBe("-");
  });

  it.each([
    [8_640_000_000_000_001, "8640000000000001"],
    [-8_640_000_000_000_001, "-8640000000000001"],
  ])("prints a stored time no Date holds, %d, as its number", (ts, printed) => {
    expect(formatTimestamp(ts)).toBe(printed);
  });
});
