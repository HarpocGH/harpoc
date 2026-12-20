import { EventEmitter } from "node:events";
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import type { MockInstance } from "vitest";
import { collectValueFromTty, promptForValueMasked } from "./tty-prompt.js";
import type { ControllingTerminal } from "./tty-prompt.js";
import { allZero, expectAbsent } from "@harpoc/test-utils";

const TYPED_PREFIX = "s3c";
const TYPED_VALUE = "s3cret";
const ENTERED_VALUE = "new-value";

interface FakeTerminal {
  terminal: ControllingTerminal;
  emit: (data: string) => void;
  emitBytes: (data: Buffer) => void;
  written: () => string;
  setRawMode: ReturnType<typeof vi.fn>;
  close: ReturnType<typeof vi.fn>;
}

function fakeTerminal(): FakeTerminal {
  const emitter = new EventEmitter();
  const chunks: string[] = [];
  const setRawMode = vi.fn();
  const close = vi.fn();
  const terminal: ControllingTerminal = {
    input: {
      setRawMode,
      on: (event, listener) => emitter.on(event, listener),
      removeListener: (event, listener) => emitter.removeListener(event, listener),
    },
    output: {
      write: (text: string) => {
        chunks.push(text);
      },
    },
    close,
  };
  return {
    terminal,
    emit: (data: string) => emitter.emit("data", Buffer.from(data, "utf8")),
    emitBytes: (data: Buffer) => emitter.emit("data", data),
    written: () => chunks.join(""),
    setRawMode,
    close,
  };
}

describe("promptForValueMasked", () => {
  it("collects the typed value on Enter without echoing it", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "Enter value: ", 1000);

    fake.emit("s3c");
    fake.emit("ret");
    fake.emit("\r");

    const value = await promise;
    expect(Buffer.from(value as Uint8Array).toString("utf8")).toBe(TYPED_VALUE);
    expectAbsent(fake.written(), TYPED_PREFIX);
    expect(fake.written()).toContain("Enter value: ");
    expect(fake.setRawMode).toHaveBeenNthCalledWith(1, true);
    expect(fake.setRawMode).toHaveBeenLastCalledWith(false);
  });

  it("supports backspace editing", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);

    fake.emit("ab");
    fake.emit("\x7f");
    fake.emit("c\n");

    const value = await promise;
    expect(Buffer.from(value as Uint8Array).toString("utf8")).toBe("ac");
  });

  it("cancels on Ctrl+C", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    fake.emit("partial");
    fake.emit("\x03");
    expect(await promise).toBe(null);
  });

  it("cancels on Ctrl+D", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    fake.emit("\x04");
    expect(await promise).toBe(null);
  });

  it("treats empty input as cancelled", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    fake.emit("\r");
    expect(await promise).toBe(null);
  });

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
    {
      keys: "multibyte text beside an arrow key",
      chunks: ["\u00fc", "\x1b[C", "\u20ac\ud83d\udd11\r"],
      expected: "\u00fc\u20ac\ud83d\udd11",
    },
  ])("drops $keys and keeps the typed text", async ({ chunks, expected }) => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    for (const chunk of chunks) {
      fake.emit(chunk);
    }
    expect(await promise).toEqual(new TextEncoder().encode(expected));
  });

  it.each<{ keys: string; chunks: string[]; expected: string }>([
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
    { keys: "a BMP character (one unit)", chunks: ["a€", "\x7f", "\r"], expected: "a" },
  ])("Backspace after $keys removes one code point", async ({ chunks, expected }) => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    for (const chunk of chunks) {
      fake.emit(chunk);
    }
    expect(await promise).toEqual(new TextEncoder().encode(expected));
  });

  it("treats an astral character erased by Backspace as empty and cancelled", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    fake.emit("\ud83d\ude00");
    fake.emit("\x7f");
    fake.emit("\r");
    expect(await promise).toBe(null);
  });

  it.each<{ split: string; text: string; at: number }>([
    { split: "an astral character split 1+3", text: "\ud83d\ude00", at: 1 },
    { split: "an astral character split 2+2", text: "\ud83d\ude00", at: 2 },
    { split: "an astral character split 3+1", text: "\ud83d\ude00", at: 3 },
    { split: "a three-byte character split 1+2", text: "€", at: 1 },
  ])("reassembles $split across two chunks", async ({ text, at }) => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    const bytes = Buffer.from(text, "utf8");
    fake.emitBytes(bytes.subarray(0, at));
    fake.emitBytes(bytes.subarray(at));
    fake.emit("\r");
    expect(await promise).toEqual(new TextEncoder().encode(text));
  });

  it("treats a split astral character erased by Backspace as empty and cancelled", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    const bytes = Buffer.from("\ud83d\ude00", "utf8");
    fake.emitBytes(bytes.subarray(0, 2));
    fake.emitBytes(bytes.subarray(2));
    fake.emit("\x7f");
    fake.emit("\r");
    expect(await promise).toBe(null);
  });

  it("treats input of arrow keys alone as empty and cancelled", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    fake.emit("\x1b[A");
    fake.emit("\x1bOB");
    fake.emit("\r");
    expect(await promise).toBe(null);
  });

  it("cancels on Ctrl+D inside a pending sequence", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", 1000);
    fake.emit("pw\x1b[1;");
    fake.emit("\x04");
    expect(await promise).toBe(null);
  });

  it("times out to null", async () => {
    const fake = fakeTerminal();
    const value = await promptForValueMasked(fake.terminal, "> ", 20);
    expect(value).toBe(null);
    expect(fake.setRawMode).toHaveBeenLastCalledWith(false);
  });
});

describe("promptForValueMasked — the keystrokes' and the value's buffers", () => {
  const PROMPT_TIMEOUT_MS = 60_000;
  let from: MockInstance<typeof Buffer.from>;

  beforeEach(() => {
    from = vi.spyOn(Buffer, "from");
  });

  afterEach(() => {
    from.mockRestore();
    vi.useRealTimers();
  });

  /** Each chunk in a buffer of its own, which the row keeps to read after the prompt settles. */
  function typed(fake: FakeTerminal, texts: string[]): Uint8Array[] {
    const chunks = texts.map((text) => new TextEncoder().encode(text));
    for (const chunk of chunks) fake.emitBytes(Buffer.from(chunk.buffer, 0, chunk.byteLength));
    return chunks;
  }

  it("on Enter: every input chunk is zero once the prompt answers, and the value is encoded into a buffer of its own that no Buffer.from took", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", PROMPT_TIMEOUT_MS);

    const chunks = typed(fake, [TYPED_PREFIX, "ret\u00fc", "\r"]);
    const value = (await promise) as Uint8Array;

    expect(Array.from(value)).toEqual(Array.from(new TextEncoder().encode(`${TYPED_VALUE}\u00fc`)));
    expect([value.byteOffset, value.buffer.byteLength]).toEqual([0, value.byteLength]);
    expect(chunks.map(allZero)).toEqual([true, true, true]);
    expect(from.mock.calls.filter((args) => args[0] === `${TYPED_VALUE}\u00fc`)).toHaveLength(0);
  });

  it("on Ctrl+C: every input chunk is zero once the prompt answers null", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", PROMPT_TIMEOUT_MS);

    const chunks = typed(fake, [TYPED_PREFIX, "ret\x03"]);

    expect(await promise).toBe(null);
    expect(chunks.map(allZero)).toEqual([true, true]);
  });

  it("at the timeout: every input chunk is zero once the prompt answers null", async () => {
    vi.useFakeTimers();
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", PROMPT_TIMEOUT_MS);

    const chunks = typed(fake, [TYPED_PREFIX, "ret"]);
    vi.advanceTimersByTime(PROMPT_TIMEOUT_MS);

    expect(await promise).toBe(null);
    expect(chunks.map(allZero)).toEqual([true, true]);
  });

  it("a character split across two chunks: both chunks zero, the character in the value", async () => {
    const fake = fakeTerminal();
    const promise = promptForValueMasked(fake.terminal, "> ", PROMPT_TIMEOUT_MS);

    const bytes = new TextEncoder().encode("\u20ac");
    const chunks = [bytes.slice(0, 1), bytes.slice(1)];
    for (const chunk of chunks) fake.emitBytes(Buffer.from(chunk.buffer, 0, chunk.byteLength));
    typed(fake, ["\r"]);

    expect(Array.from((await promise) as Uint8Array)).toEqual(Array.from(bytes));
    expect(chunks.map(allZero)).toEqual([true, true]);
  });
});

describe("collectValueFromTty", () => {
  it("returns null when no controlling terminal is available", async () => {
    const value = await collectValueFromTty({ subject: "k", operation: "create" }, () => null);
    expect(value).toBe(null);
  });

  it("prompts on the opened terminal and closes it afterwards", async () => {
    const fake = fakeTerminal();
    const promise = collectValueFromTty(
      { subject: "my-key", operation: "rotate" },
      () => fake.terminal,
    );

    fake.emit("new-value\r");

    const value = await promise;
    expectAbsent(fake.written(), ENTERED_VALUE);
    expect(Buffer.from(value as Uint8Array).toString("utf8")).toBe(ENTERED_VALUE);
    expect(fake.written()).toContain('"my-key"');
    expect(fake.written()).toContain("Enter new value");
    expect(fake.close).toHaveBeenCalled();
  });

  it("closes the terminal even when the prompt is cancelled", async () => {
    const fake = fakeTerminal();
    const promise = collectValueFromTty({ subject: "k", operation: "create" }, () => fake.terminal);
    fake.emit("\x03");
    expect(await promise).toBe(null);
    expect(fake.close).toHaveBeenCalled();
  });
});
