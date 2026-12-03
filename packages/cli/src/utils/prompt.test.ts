import { PassThrough } from "node:stream";
import { describe, expect, it, vi, type Mock } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { promptConfirm, promptHidden } from "./prompt.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";

const HIDDEN_VALUE = "super-hidden";
const TYPED_PASSWORD = "hunter2";

function sink(): PassThrough {
  return new PassThrough();
}

type RawModeInput = PassThrough & {
  isRaw?: boolean;
  setRawMode: Mock<(mode: boolean) => unknown>;
};

function rawModeInput(isRaw?: boolean): RawModeInput {
  const input = new PassThrough() as RawModeInput;
  if (isRaw !== undefined) input.isRaw = isRaw;
  input.setRawMode = vi.fn<(mode: boolean) => unknown>(() => input);
  return input;
}

describe("promptHidden", () => {
  it("resolves a single-chunk line including its newline (piped stdin)", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.write("hunter2\n");
    await expect(p).resolves.toBe("hunter2");
  });

  it("resolves a CRLF-terminated line", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.write("hunter2\r\n");
    await expect(p).resolves.toBe("hunter2");
  });

  it("pushes back input after the terminator for the next prompt", async () => {
    const input = new PassThrough();
    const first = promptHidden("1: ", input, sink());
    input.write("alpha\nbeta\n");
    await expect(first).resolves.toBe("alpha");
    const second = promptHidden("2: ", input, sink());
    await expect(second).resolves.toBe("beta");
  });

  it("pushes back across CRLF pairs", async () => {
    const input = new PassThrough();
    const first = promptHidden("1: ", input, sink());
    input.write("alpha\r\nbeta\r\n");
    await expect(first).resolves.toBe("alpha");
    const second = promptHidden("2: ", input, sink());
    await expect(second).resolves.toBe("beta");
  });

  it.each<{ enter: string }>([{ enter: "\n" }, { enter: "\r\n" }])(
    "pushes back the raw bytes after Enter ($enter): a character split across the Enter chunk reaches the next prompt whole",
    async ({ enter }) => {
      const input = new PassThrough();
      const bytes = Buffer.from("😀", "utf8");
      const first = promptHidden("1: ", input, sink());
      input.write(Buffer.concat([Buffer.from(`pw${enter}`, "utf8"), bytes.subarray(0, 2)]));
      await expect(first).resolves.toBe("pw");
      const second = promptHidden("2: ", input, sink());
      input.write(Buffer.concat([bytes.subarray(2), Buffer.from(enter, "utf8")]));
      await expect(second).resolves.toBe("😀");
    },
  );

  it("treats EOF as the line terminator", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.end("partial");
    await expect(p).resolves.toBe("partial");
  });

  it("resolves empty on immediate EOF instead of dangling", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.end();
    await expect(p).resolves.toBe("");
  });

  it("a prompt after EOF resolves empty instead of hanging", async () => {
    const input = new PassThrough();
    const first = promptHidden("1: ", input, sink());
    input.end("only\n");
    await expect(first).resolves.toBe("only");
    const second = promptHidden("2: ", input, sink());
    await expect(second).resolves.toBe("");
  });

  it("assembles per-character chunks (TTY-style delivery)", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    for (const ch of ["a", "b", "c"]) {
      input.write(ch);
    }
    input.write("\r");
    await expect(p).resolves.toBe("abc");
  });

  it("applies backspace within a chunk", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.write("abcd\x7f\x7f\n");
    await expect(p).resolves.toBe("ab");
  });

  it("rejects on Ctrl+C", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.write("ab\x03");
    await expect(p).rejects.toThrow("User cancelled");
  });

  it("a cancellation is INVALID_INPUT, so the CLI's net prints its words", async () => {
    const input = new PassThrough();
    const p = promptHidden("pw: ", input, sink());
    input.write("\x03");
    const err = await expectVaultError(() => p, ErrorCode.INVALID_INPUT);
    expect(err.message).toBe("User cancelled");
  });

  it("writes the prompt to the output stream, never the value", async () => {
    const input = new PassThrough();
    const out = sink();
    let seen = "";
    out.on("data", (d: Buffer) => {
      seen += d.toString("utf8");
    });
    const p = promptHidden("Secret value: ", input, out);
    input.write(`${HIDDEN_VALUE}\n`);
    await p;
    expectAbsent(seen, HIDDEN_VALUE);
    expect(seen).toContain("Secret value: ");
  });

  it("never echoes typed characters when the output is a TTY", async () => {
    const input = new PassThrough() as PassThrough & {
      isTTY: boolean;
      setRawMode: (mode: boolean) => unknown;
    };
    input.isTTY = true;
    input.setRawMode = () => input;
    const out = sink() as PassThrough & { isTTY: boolean };
    out.isTTY = true;
    let seen = "";
    out.on("data", (d: Buffer) => {
      seen += d.toString("utf8");
    });
    const p = promptHidden("Password: ", input, out);
    for (const ch of ["h", "u", "n", "t", "e", "r", "2"]) {
      input.write(ch);
    }
    input.write("\r");
    await expect(p).resolves.toBe(TYPED_PASSWORD);
    expectAbsent(seen, TYPED_PASSWORD);
    expect(seen).toContain("Password: ");
    expect(seen.replace("Password: ", "").replace(/\r?\n/g, "")).toBe("");
  });

  it.each<{
    path: string;
    isRaw: boolean | undefined;
    settle: (input: RawModeInput, pending: Promise<string>) => Promise<void>;
  }>([
    {
      path: "Enter",
      isRaw: undefined,
      settle: async (input, pending) => {
        input.write("hunter2\r");
        await expect(pending).resolves.toBe("hunter2");
      },
    },
    {
      path: "Ctrl+C",
      isRaw: undefined,
      settle: async (input, pending) => {
        input.write("hun\x03");
        await expect(pending).rejects.toThrow("User cancelled");
      },
    },
    {
      path: "EOF",
      isRaw: undefined,
      settle: async (input, pending) => {
        input.end("hunter2");
        await expect(pending).resolves.toBe("hunter2");
      },
    },
    {
      path: "Enter, the input already raw",
      isRaw: true,
      settle: async (input, pending) => {
        input.write("hunter2\r");
        await expect(pending).resolves.toBe("hunter2");
      },
    },
  ])(
    "engages raw mode before the first keystroke and restores it on $path",
    async ({ isRaw, settle }) => {
      const input = rawModeInput(isRaw);
      const pending = promptHidden("Password: ", input, sink());
      expect(input.setRawMode.mock.calls).toEqual([[true]]);
      await settle(input, pending);
      expect(input.setRawMode.mock.calls).toEqual([[true], [isRaw ?? false]]);
    },
  );

  it.each<{ keys: string; chunks: string[]; expected: string }>([
    { keys: "an arrow key (CSI)", chunks: ["\x1b[D", "p", "w", "\r"], expected: "pw" },
    {
      keys: "a CSI with parameters (Ctrl+Left)",
      chunks: ["\x1b[1;5D", "pw", "\r"],
      expected: "pw",
    },
    { keys: "an application-mode arrow (SS3)", chunks: ["\x1bOD", "pw\r"], expected: "pw" },
    { keys: "F1 (SS3)", chunks: ["p", "\x1bOP", "w\r"], expected: "pw" },
    { keys: "a CSI split across two chunks", chunks: ["\x1b[", "Dpw\r"], expected: "pw" },
    {
      keys: "bracketed-paste markers around pasted text",
      chunks: ["\x1b[200~pw\x1b[201~", "\r"],
      expected: "pw",
    },
    { keys: "an Alt chord (ESC and one printable)", chunks: ["\x1bx", "pw\r"], expected: "pw" },
    {
      keys: "a second ESC that re-opens the sequence (ESC ESC [ D consumed whole)",
      chunks: ["\x1b\x1b[D", "pw\r"],
      expected: "pw",
    },
    {
      keys: "a bare ESC keypress, the next key kept",
      chunks: ["\x1b", "p", "w\r"],
      expected: "pw",
    },
    { keys: "a bare ESC before Enter", chunks: ["pw", "\x1b", "\r"], expected: "pw" },
    { keys: "a sequence cut short by Enter", chunks: ["pw\x1b[1;", "\r"], expected: "pw" },
    {
      keys: "an arrow before a backspace",
      chunks: ["pwx", "\x1b[D", "\x7f", "\r"],
      expected: "pw",
    },
    {
      keys: "C0 control bytes (Ctrl+A, Ctrl+Z, NUL)",
      chunks: ["\x01p\x1aw\x00", "\r"],
      expected: "pw",
    },
    { keys: "a tab", chunks: ["p\tw\r"], expected: "pw" },
  ])("in raw mode drops $keys and keeps the typed text", async ({ chunks, expected }) => {
    const input = rawModeInput();
    const pending = promptHidden("Password: ", input, sink());
    for (const chunk of chunks) {
      input.write(chunk);
    }
    await expect(pending).resolves.toBe(expected);
  });

  it("in raw mode keeps multibyte text beside an arrow key", async () => {
    const input = rawModeInput();
    const pending = promptHidden("Password: ", input, sink());
    input.write("\u00fc");
    input.write("\x1b[C");
    input.write("\u20ac\ud83d\udd11\r");
    await expect(pending).resolves.toBe("\u00fc\u20ac\ud83d\udd11");
  });

  it.each<{ keys: string; chunks: string[]; expected: string }>([
    { keys: "an astral character alone", chunks: ["\ud83d\ude00", "\x7f", "\r"], expected: "" },
    {
      keys: "an astral character after text",
      chunks: ["a\ud83d\ude00", "\x7f", "\r"],
      expected: "a",
    },
    {
      keys: "an astral character, more text typed after",
      chunks: ["\ud83d\ude00", "\x7f", "pw\r"],
      expected: "pw",
    },
    {
      keys: "two astral characters, one removed",
      chunks: ["\ud83d\ude00\ud83d\udd11", "\x7f", "\r"],
      expected: "\ud83d\ude00",
    },
    { keys: "an astral character, Ctrl+H", chunks: ["a\ud83d\ude00\b\r"], expected: "a" },
    { keys: "a BMP character (one unit)", chunks: ["a\u20ac", "\x7f", "\r"], expected: "a" },
  ])("in raw mode Backspace after $keys removes one code point", async ({ chunks, expected }) => {
    const input = rawModeInput();
    const pending = promptHidden("Password: ", input, sink());
    for (const chunk of chunks) {
      input.write(chunk);
    }
    await expect(pending).resolves.toBe(expected);
  });

  it("piped Backspace after an astral character removes one code point", async () => {
    const input = new PassThrough();
    const pending = promptHidden("pw: ", input, sink());
    input.write("a\ud83d\ude00\x7f\n");
    await expect(pending).resolves.toBe("a");
  });

  it.each<{ split: string; text: string; at: number }>([
    { split: "an astral character split 1+3", text: "\ud83d\ude00", at: 1 },
    { split: "an astral character split 2+2", text: "\ud83d\ude00", at: 2 },
    { split: "an astral character split 3+1", text: "\ud83d\ude00", at: 3 },
    { split: "a three-byte character split 1+2", text: "\u20ac", at: 1 },
  ])("in raw mode reassembles $split across two chunks", async ({ text, at }) => {
    const input = rawModeInput();
    const pending = promptHidden("Password: ", input, sink());
    const bytes = Buffer.from(text, "utf8");
    input.write(bytes.subarray(0, at));
    input.write(bytes.subarray(at));
    input.write("\r");
    await expect(pending).resolves.toBe(text);
  });

  it("in raw mode Backspace after a split astral character removes it whole", async () => {
    const input = rawModeInput();
    const pending = promptHidden("Password: ", input, sink());
    const bytes = Buffer.from("\ud83d\ude00", "utf8");
    input.write(bytes.subarray(0, 2));
    input.write(bytes.subarray(2));
    input.write("\x7f");
    input.write("\r");
    await expect(pending).resolves.toBe("");
  });

  it("piped stdin reassembles an astral character split across two chunks", async () => {
    const input = new PassThrough();
    const pending = promptHidden("pw: ", input, sink());
    const bytes = Buffer.from("\ud83d\ude00", "utf8");
    input.write(bytes.subarray(0, 2));
    input.write(bytes.subarray(2));
    input.write("\n");
    await expect(pending).resolves.toBe("\ud83d\ude00");
  });

  it("in raw mode Ctrl+C inside a pending sequence still cancels", async () => {
    const input = rawModeInput();
    const pending = promptHidden("Password: ", input, sink());
    input.write("pw\x1b[1;");
    input.write("\x03");
    await expect(pending).rejects.toThrow("User cancelled");
  });

  it("piped stdin keeps escape sequences and control bytes (the raw-mode-only control)", async () => {
    const input = new PassThrough();
    const pending = promptHidden("pw: ", input, sink());
    input.write("\x1b[Dp\tw\x01\n");
    await expect(pending).resolves.toBe("\x1b[Dp\tw\x01");
  });
});

describe("promptConfirm", () => {
  it("resolves true for a newline-terminated y", async () => {
    const input = new PassThrough();
    const p = promptConfirm("Delete?", input, sink());
    input.write("y\n");
    await expect(p).resolves.toBe(true);
  });

  it("is case-insensitive and trims whitespace", async () => {
    const input = new PassThrough();
    const p = promptConfirm("Delete?", input, sink());
    input.write(" Y \r\n");
    await expect(p).resolves.toBe(true);
  });

  it("resolves false for n and for an empty line", async () => {
    const input = new PassThrough();
    const first = promptConfirm("1?", input, sink());
    input.write("n\n\n");
    await expect(first).resolves.toBe(false);
    const second = promptConfirm("2?", input, sink());
    await expect(second).resolves.toBe(false);
  });

  it("treats EOF as the line terminator: piped y without newline confirms", async () => {
    const input = new PassThrough();
    const p = promptConfirm("Delete?", input, sink());
    input.end("y");
    await expect(p).resolves.toBe(true);
  });

  it("settles false on immediate EOF instead of dangling", async () => {
    const input = new PassThrough();
    const p = promptConfirm("Delete?", input, sink());
    input.end();
    await expect(p).resolves.toBe(false);
  });

  it("a prompt after EOF resolves false instead of hanging", async () => {
    const input = new PassThrough();
    const first = promptConfirm("1?", input, sink());
    input.end("y\n");
    await expect(first).resolves.toBe(true);
    const second = promptConfirm("2?", input, sink());
    await expect(second).resolves.toBe(false);
  });

  it("pushes back input after the terminator for the next prompt", async () => {
    const input = new PassThrough();
    const confirm = promptConfirm("Sure?", input, sink());
    input.write("y\nleftover\n");
    await expect(confirm).resolves.toBe(true);
    const next = promptHidden("pw: ", input, sink());
    await expect(next).resolves.toBe("leftover");
  });

  it("rejects on a stream error", async () => {
    const input = new PassThrough();
    const p = promptConfirm("Delete?", input, sink());
    input.destroy(new Error("boom"));
    await expect(p).rejects.toThrow("boom");
  });

  it("writes the prompt with the [y/N] hint to the output stream", async () => {
    const input = new PassThrough();
    const out = sink();
    let seen = "";
    out.on("data", (d: Buffer) => {
      seen += d.toString("utf8");
    });
    const p = promptConfirm("Delete secret x?", input, out);
    input.write("y\n");
    await p;
    expect(seen).toContain("Delete secret x? [y/N] ");
  });
});
