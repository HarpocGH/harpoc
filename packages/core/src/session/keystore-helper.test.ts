import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { runKeystoreHelper } from "./keystore-helper.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn(actual.spawn) };
});

const NODE = process.execPath;
const HELPER_TEXT = "helper-text-marker-3f9c";
const MARKER = "zq-foreign-text-marker";
const KEY_HEX = "5c".repeat(32);

/**
 * Direct pins for the generic bridge-runner guards: output caps,
 * settle-once, EPIPE tolerance, timeout. The platform bridges (DPAPI,
 * Keychain, secret-tool, keyctl) are thin wrappers over this seam, so a
 * regression here would surface on every platform — the fake "bridge" is
 * node itself with inline scripts.
 */
describe("runKeystoreHelper — generic guards", () => {
  it("roundtrips stdin to stdout on a clean exit", async () => {
    const result = await runKeystoreHelper(
      NODE,
      ["-e", "process.stdin.pipe(process.stdout)"],
      "payload-bytes",
      { label: "Echo" },
    );
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("payload-bytes");
  });

  it("rejects oversized stdout instead of buffering it unbounded (64 KiB cap)", async () => {
    await expect(
      runKeystoreHelper(
        NODE,
        ["-e", "process.stdout.write(Buffer.alloc(70 * 1024, 65), () => process.exit(0))"],
        "",
        { label: "Oversize" },
      ),
    ).rejects.toMatchObject({
      code: ErrorCode.SESSION_FILE_ERROR,
      message: expect.stringContaining("oversized output") as string,
    });
  });

  it("the standard-error buffer holds 4 096 bytes exactly", async () => {
    const r = await runKeystoreHelper(
      NODE,
      [
        "-e",
        'process.stderr.write("a".repeat(4095), () => setTimeout(() => process.stderr.write("b".repeat(2049), () => process.exit(3)), 50));',
      ],
      "",
      { label: "probe", expectZeroExit: false },
    );
    expect(Buffer.byteLength(r.stderr)).toBe(4096);
    expect(r.stderr.endsWith("ab")).toBe(true);
  });

  it("a silent helper and one that writes 4 096 bytes are unchanged", async () => {
    const silent = await runKeystoreHelper(NODE, ["-e", "process.exit(3)"], "", {
      label: "probe",
      expectZeroExit: false,
    });
    expect(silent.stderr).toBe("");
    const full = await runKeystoreHelper(
      NODE,
      ["-e", 'process.stderr.write("c".repeat(4096), () => process.exit(3))'],
      "",
      { label: "probe", expectZeroExit: false },
    );
    expect(Buffer.byteLength(full.stderr)).toBe(4096);
    expect(full.stderr).toBe("c".repeat(4096));
  });

  it("a non-zero exit names the label and the exit status, nothing the helper wrote", async () => {
    const err = await expectVaultError(
      () =>
        runKeystoreHelper(
          NODE,
          ["-e", `process.stderr.write(${JSON.stringify(HELPER_TEXT)}, () => process.exit(3))`],
          "",
          { label: "StderrSpam" },
        ),
      ErrorCode.SESSION_FILE_ERROR,
    );
    expectAbsent(err.message, HELPER_TEXT);
    expect(err.message).toBe("Session file error: StderrSpam failed (exit 3)");
  });

  it("settles exactly once when output arrives before a non-zero exit", async () => {
    // A bridge that writes output AND fails: the close-time rejection must be
    // the only settlement (no resolve-then-reject crash).
    await expect(
      runKeystoreHelper(
        NODE,
        ["-e", 'process.stdout.write("partial", () => process.exit(2))'],
        "",
        { label: "SettleOnce" },
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SESSION_FILE_ERROR });
  });

  it("tolerates a child that exits without reading stdin (EPIPE)", async () => {
    // 1 MiB payload overflows the pipe buffer; the immediate exit makes the
    // write EPIPE. Pre-hardening this crashed with an unhandled stream error.
    const result = await runKeystoreHelper(
      NODE,
      ["-e", "process.exit(0)"],
      "x".repeat(1024 * 1024),
      { label: "Epipe", expectZeroExit: false },
    );
    expect(result.exitCode).toBe(0);
  });

  it("kills a hung bridge at the timeout", async () => {
    await expect(
      runKeystoreHelper(NODE, ["-e", "setTimeout(() => {}, 60000)"], "", {
        label: "Hang",
        timeoutMs: 500,
      }),
    ).rejects.toMatchObject({
      code: ErrorCode.SESSION_FILE_ERROR,
      message: expect.stringContaining("timed out after 500ms") as string,
    });
  });

  it("expectZeroExit: false returns the non-zero exit to the caller (miss signaling)", async () => {
    const result = await runKeystoreHelper(NODE, ["-e", "process.exit(1)"], "", {
      label: "Miss",
      expectZeroExit: false,
    });
    expect(result.exitCode).toBe(1);
  });

  it("a helper that does not start names node's code, not its text", async () => {
    const err = await expectVaultError(
      () => runKeystoreHelper("/nonexistent/keystore-bridge", [], "", { label: "Ghost" }),
      ErrorCode.SESSION_FILE_ERROR,
    );
    expect(err.message).toBe("Session file error: Ghost helper failed to start: ENOENT");
  });

  it("a helper whose start fails with an unlisted code reads unknown error, never the error's text", async () => {
    const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
    vi.mocked(spawn).mockImplementationOnce((command, args, options) => {
      const child = actual.spawn(command, args, options);
      Object.defineProperty(child, "pid", { value: undefined });
      queueMicrotask(() => child.emit("error", Object.assign(new Error(MARKER), { code: MARKER })));
      return child;
    });

    const err = await expectVaultError(
      () => runKeystoreHelper(NODE, ["-e", "setTimeout(() => {}, 60000)"], "", { label: "Ghost" }),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("Session file error: Ghost helper failed to start: unknown error");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it("a helper node refuses at its call (an empty path) names no code and nothing of node's text", async () => {
    const err = await expectVaultError(
      () => runKeystoreHelper("", [], "", { label: "Empty" }),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expect(err.message).toBe("Session file error: Empty helper failed to start: unknown error");
  });

  it("a spawn that throws at its call names node's code, not its text", async () => {
    vi.mocked(spawn).mockImplementationOnce(() => {
      throw Object.assign(new Error(MARKER), { code: "ETXTBSY" });
    });

    const err = await expectVaultError(
      () => runKeystoreHelper(NODE, [], "", { label: "Ghost" }),
      ErrorCode.SESSION_FILE_ERROR,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe("Session file error: Ghost helper failed to start: ETXTBSY");
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it("an error from a child that started is no failed start: its close settles the call", async () => {
    const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
    vi.mocked(spawn).mockImplementationOnce((command, args, options) => {
      const child = actual.spawn(command, args, options);
      queueMicrotask(() =>
        child.emit("error", Object.assign(new Error(MARKER), { code: "EPERM" })),
      );
      return child;
    });

    const result = await runKeystoreHelper(
      NODE,
      ["-e", "process.stdin.pipe(process.stdout)"],
      "payload-bytes",
      { label: "Started" },
    );

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("payload-bytes");
  });
});

interface StdoutRecord {
  chunks: Buffer[];
  closed: Promise<void>;
  child: ChildProcess | undefined;
}

async function recordStdout(): Promise<StdoutRecord> {
  const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  let markClosed = (): void => undefined;
  const record: StdoutRecord = {
    chunks: [],
    closed: new Promise<void>((resolve) => {
      markClosed = resolve;
    }),
    child: undefined,
  };
  vi.mocked(spawn).mockImplementationOnce((command, args, options) => {
    const child = actual.spawn(command, args, options);
    child.stdout?.on("data", (chunk: Buffer) => {
      record.chunks.push(chunk);
    });
    child.on("close", () => {
      markClosed();
    });
    record.child = child;
    return child;
  });
  return record;
}

describe("runKeystoreHelper — the standard output's chunks are zeroed", () => {
  it("a clean exit: every chunk of standard output is zero once the call resolves", async () => {
    const record = await recordStdout();

    const result = await runKeystoreHelper(
      NODE,
      ["-e", "process.stdin.pipe(process.stdout)"],
      KEY_HEX,
      { label: "Echo" },
    );

    expect(result.stdout === KEY_HEX).toBe(true);
    expect(record.chunks.length).toBeGreaterThan(0);
    expect(record.chunks.every(allZero)).toBe(true);
  });

  it("a non-zero exit: every chunk is zero once the call rejects", async () => {
    const record = await recordStdout();

    await expectVaultError(
      () =>
        runKeystoreHelper(
          NODE,
          ["-e", `process.stdout.write(${JSON.stringify(KEY_HEX)}, () => process.exit(2))`],
          "",
          { label: "Partial" },
        ),
      ErrorCode.SESSION_FILE_ERROR,
    );
    await record.closed;

    expect(record.chunks.length).toBeGreaterThan(0);
    expect(record.chunks.every(allZero)).toBe(true);
  });

  it("oversized output: every chunk, the one past the cap among them, is zero", async () => {
    const record = await recordStdout();

    await expectVaultError(
      () =>
        runKeystoreHelper(
          NODE,
          ["-e", "process.stdout.write(Buffer.alloc(200 * 1024, 65), () => process.exit(0))"],
          "",
          { label: "Oversize" },
        ),
      ErrorCode.SESSION_FILE_ERROR,
    );
    await record.closed;

    expect(record.chunks.length).toBeGreaterThan(1);
    expect(record.chunks.every(allZero)).toBe(true);
  });

  it("a chunk that reaches the call after it settled is zeroed on arrival", async () => {
    const record = await recordStdout();
    await runKeystoreHelper(NODE, ["-e", "process.stdin.pipe(process.stdout)"], KEY_HEX, {
      label: "Echo",
    });
    const late = Buffer.from(KEY_HEX);

    record.child?.stdout?.emit("data", late);

    expect(allZero(late)).toBe(true);
  });
});
