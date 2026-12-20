import { closeSync, openSync } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import { ReadStream, WriteStream } from "node:tty";

const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;

export interface TtyPromptOptions {
  /** Secret name shown in the prompt (display only). */
  subject: string;
  operation: "create" | "rotate";
  timeoutMs?: number;
}

export interface MaskedPromptInput {
  setRawMode?(mode: boolean): unknown;
  on(event: "data", listener: (chunk: Buffer) => void): unknown;
  removeListener(event: "data", listener: (chunk: Buffer) => void): unknown;
}

export interface MaskedPromptOutput {
  write(text: string): unknown;
}

export interface ControllingTerminal {
  input: MaskedPromptInput;
  output: MaskedPromptOutput;
  close(): void;
}

type EscapeState = "ground" | "escape" | "csi" | "ss3";

function nextEscapeState(state: EscapeState, char: string): EscapeState | null {
  const code = char.charCodeAt(0);
  if (state === "escape") {
    if (char === "[") return "csi";
    if (char === "O") return "ss3";
    if (code >= 0x20 && code <= 0x7e) return "ground";
  } else if (state === "csi") {
    if (code >= 0x20 && code <= 0x3f) return "csi";
    if (code >= 0x40 && code <= 0x7e) return "ground";
  } else if (state === "ss3") {
    if (code >= 0x40 && code <= 0x7e) return "ground";
  }
  return char === "\x1b" ? "escape" : null;
}

function dropLastCodePoint(value: string): string {
  const last = value.charCodeAt(value.length - 1);
  const previous = value.charCodeAt(value.length - 2);
  const pair = last >= 0xdc00 && last <= 0xdfff && previous >= 0xd800 && previous <= 0xdbff;
  return value.slice(0, pair ? -2 : -1);
}

/**
 * Open the process's controlling terminal directly — NOT stdin/stdout, which
 * over the stdio MCP transport carry the JSON-RPC stream. Returns null when no
 * controlling terminal is available (GUI-spawned hosts, redirected consoles),
 * which is exactly the thesis's condition for skipping this channel.
 */
export function openControllingTerminal(): ControllingTerminal | null {
  try {
    if (process.platform === "win32") {
      return openTerminalFds("\\\\.\\CONIN$", "\\\\.\\CONOUT$");
    }
    return openTerminalFds("/dev/tty", "/dev/tty");
  } catch {
    return null;
  }
}

function openTerminalFds(inputPath: string, outputPath: string): ControllingTerminal | null {
  const fdIn = openSync(inputPath, "r+");
  let fdOut: number;
  try {
    fdOut = openSync(outputPath, "w");
  } catch (err) {
    closeSync(fdIn);
    throw err;
  }

  let input: ReadStream;
  let output: WriteStream;
  try {
    input = new ReadStream(fdIn);
    output = new WriteStream(fdOut);
  } catch (err) {
    closeSync(fdIn);
    closeSync(fdOut);
    throw err;
  }

  if (!input.isTTY || !output.isTTY) {
    input.destroy();
    output.destroy();
    return null;
  }

  return {
    input,
    output,
    close: () => {
      input.destroy();
      output.destroy();
    },
  };
}

/**
 * Masked line read on an already-open terminal: raw mode, no echo, Enter
 * confirms, Backspace edits, Ctrl+C / Ctrl+D / empty input / timeout cancel
 * (→ null, the caller falls through to the deferred channel). A key that is not
 * text is dropped whole: an ESC-led CSI (`ESC [`) or SS3 (`ESC O`) sequence,
 * even when split across chunks after its introducer, an Alt chord (ESC and one
 * printable), a bare ESC, and every other C0 control byte. Mirrors the CLI's
 * hidden prompt semantics in raw mode.
 */
export function promptForValueMasked(
  terminal: ControllingTerminal,
  promptText: string,
  timeoutMs: number,
): Promise<Uint8Array | null> {
  return new Promise((resolve) => {
    const { input, output } = terminal;
    let value = "";
    const decoder = new StringDecoder("utf8");
    let escape: EscapeState = "ground";
    let done = false;

    const finish = (result: Uint8Array | null): void => {
      if (done) return;
      done = true;
      clearTimeout(timeoutId);
      input.removeListener("data", onData);
      input.setRawMode?.(false);
      output.write("\n");
      resolve(result);
    };

    const timeoutId = setTimeout(() => finish(null), timeoutMs);

    const onData = (chunk: Buffer): void => {
      let text: string;
      try {
        text = decoder.write(chunk);
      } finally {
        chunk.fill(0);
      }
      for (const char of text) {
        const next = nextEscapeState(escape, char);
        escape = next ?? "ground";
        if (next !== null) continue;
        if (char === "\r" || char === "\n") {
          finish(value.length > 0 ? new TextEncoder().encode(value) : null);
          return;
        }
        if (char === "\x7f" || char === "\b") {
          value = dropLastCodePoint(value);
          continue;
        }
        if (char === "\x03" || char === "\x04") {
          finish(null);
          return;
        }
        if (char < " ") {
          continue;
        }
        value += char;
      }
      if (escape === "escape") escape = "ground";
    };

    output.write(promptText);
    input.setRawMode?.(true);
    input.on("data", onData);
  });
}

/**
 * The thesis's middle value-collection channel (priority 2, CLI stdin prompt):
 * a masked prompt on the controlling terminal. Returns null when no terminal
 * is available, the user cancels, or the prompt times out — the caller then
 * falls back to deferred/pending creation.
 */
export async function collectValueFromTty(
  options: TtyPromptOptions,
  openTerminal: () => ControllingTerminal | null = openControllingTerminal,
): Promise<Uint8Array | null> {
  const terminal = openTerminal();
  if (!terminal) return null;

  const verb = options.operation === "create" ? "Enter value" : "Enter new value";
  const promptText = `\n[harpoc] ${verb} for secret "${options.subject}" (input hidden, Enter to confirm, Ctrl+C to skip): `;

  try {
    return await promptForValueMasked(
      terminal,
      promptText,
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    );
  } finally {
    terminal.close();
  }
}
