import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { printTable, printJson, printRecord, handleError, formatTimestamp } from "./output.js";

const MARKER = "zq-foreign-text-marker";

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
});

describe("printJson", () => {
  it("prints JSON to stdout", () => {
    printJson({ key: "value" });
    expect(consoleOutput[0]).toBe(JSON.stringify({ key: "value" }, null, 2));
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

  it("formats a second-based timestamp", () => {
    const result = formatTimestamp(1709251200);
    expect(result).toMatch(/2024-03-01/);
  });

  it("returns '-' for null", () => {
    expect(formatTimestamp(null)).toBe("-");
  });
});
