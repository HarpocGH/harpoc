import { describe, expect, it } from "vitest";
import { MARKER, capForms } from "./__fixtures__/cap-walk.js";
import { redactionReach } from "./output-sanitizer.js";
import { spawnCaptured } from "./spawn-captured.js";
import { expectAbsent } from "@harpoc/test-utils";

const ENV: Record<string, string> = {
  PATH: process.env.PATH ?? process.env.Path ?? "",
  ...(process.platform === "win32" && process.env.SystemRoot
    ? { SystemRoot: process.env.SystemRoot }
    : {}),
};
const SECRET = "s3cret-value";
const WIDE = "Zq7\u20ac\u00fc\u{1f511}9x";
const QUOTED = 'k9"Zq7\u20acx';
const LONG = "long-value-0123456789-abcdefgh";
const LINED_FIRST = "line-1-Zq7";
const LINED = `${LINED_FIRST}\nline-2-k3y\nline-3-9x\n`;
const CAP = 256;

function nodeWriting(text: string): string[] {
  return ["-e", `process.stdout.write(${JSON.stringify(text)})`];
}

function nodeWritingBoth(stdout: string, stderr: string, exitCode = 0): string[] {
  const hex = (text: string): string => Buffer.from(text, "utf8").toString("hex");
  return [
    "-e",
    `process.stdout.write(Buffer.from("${hex(stdout)}","hex"));` +
      `process.stderr.write(Buffer.from("${hex(stderr)}","hex"));` +
      `process.exitCode=${String(exitCode)}`,
  ];
}

describe("spawnCaptured — the redacted flag", () => {
  it("is true only when a redaction changed the captured output", async () => {
    const echo = await spawnCaptured(process.execPath, nodeWriting("token=s3cret-value"), {
      env: ENV,
      timeoutMs: 10_000,
      redact: [SECRET],
    });
    expectAbsent(echo.stdout, SECRET);
    expect(echo.stdout).toBe("token=[REDACTED]");
    expect(echo.redacted).toBe(true);

    const clean = await spawnCaptured(process.execPath, nodeWriting("token=nothing"), {
      env: ENV,
      timeoutMs: 10_000,
      redact: ["s3cret-value"],
    });
    expect(clean.stdout).toBe("token=nothing");
    expect(clean.redacted).toBe(false);
  });

  it("is true when only stderr carried the credential", async () => {
    const r = await spawnCaptured(
      process.execPath,
      ["-e", `process.stderr.write(${JSON.stringify("token=s3cret-value")})`],
      { env: ENV, timeoutMs: 10_000, redact: [SECRET] },
    );
    expect(r.stdout).toBe("");
    expectAbsent(r.stderr, SECRET);
    expect(r.stderr).toBe("token=[REDACTED]");
    expect(r.redacted).toBe(true);
  });

  it("is true when an encoded form of the credential was redacted", async () => {
    const b64 = Buffer.from("s3cret-value", "utf8").toString("base64");
    const r = await spawnCaptured(process.execPath, nodeWriting(`token=${b64}`), {
      env: ENV,
      timeoutMs: 10_000,
      redact: [SECRET],
    });
    expectAbsent(r.stdout, b64);
    expect(r.stdout).toBe("token=[REDACTED]");
    expect(r.redacted).toBe(true);
  });

  it("is false on a spawn failure", async () => {
    const failed = await spawnCaptured("/nonexistent/harpoc-no-such-binary", [], {
      env: ENV,
      timeoutMs: 10_000,
      redact: ["s3cret-value"],
    });
    expect(failed.spawn_failed).toBe(true);
    expect(failed.redacted).toBe(false);
  });
});

describe("spawnCaptured — a value with line feeds", () => {
  it("that a child writes with CR LF is redacted whole, as one marker, on each stream", async () => {
    const written = LINED.split("\n").join("\r\n");
    const r = await spawnCaptured(
      process.execPath,
      nodeWritingBoth(`out:\r\n${written}end`, `err:\r\n${written}end`),
      { env: ENV, timeoutMs: 10_000, redact: [LINED] },
    );
    expectAbsent(r.stdout, LINED_FIRST, "standard output");
    expectAbsent(r.stderr, LINED_FIRST, "standard error");
    expect(r.stdout).toBe(`out:\r\n${MARKER}end`);
    expect(r.stderr).toBe(`err:\r\n${MARKER}end`);
    expect(r.redacted).toBe(true);
  });
});

describe("spawnCaptured — a value at the cap", () => {
  it.each(capForms(WIDE).map((form) => [form.name, form.text]))(
    "the %s form across the cap leaves one whole marker and nothing behind it, on each stream",
    async (_name, form) => {
      const first = ".".repeat(CAP - 1);
      const last = ".".repeat(CAP - Buffer.byteLength(form, "utf8") + 1);
      const r = await spawnCaptured(
        process.execPath,
        nodeWritingBoth(`${first}${form},behind`, `${last}${form},behind`),
        { env: ENV, timeoutMs: 10_000, redact: [WIDE], maxOutputBytes: CAP },
      );
      expectAbsent(r.stderr, form.slice(0, 4), "standard error");
      expect(r.stdout === first + MARKER).toBe(true);
      expect(r.stderr === last + MARKER).toBe(true);
      expect(r.truncated).toBe(true);
      expect(r.redacted).toBe(true);
    },
  );

  it("a value wholly behind the cap leaves both streams as they stand and redacted false", async () => {
    const front = ".".repeat(CAP);
    const r = await spawnCaptured(
      process.execPath,
      nodeWritingBoth(`${front}${WIDE}`, `${front}${WIDE}`),
      { env: ENV, timeoutMs: 10_000, redact: [WIDE], maxOutputBytes: CAP },
    );
    expectAbsent(r.stdout, WIDE.slice(0, 3), "standard output");
    expectAbsent(r.stderr, WIDE.slice(0, 3), "standard error");
    expect(r.stdout).toBe(front);
    expect(r.stderr).toBe(front);
    expect(r.truncated).toBe(true);
    expect(r.redacted).toBe(false);
  });

  it("a value in front of the cap lets in no byte from behind it, on each stream", async () => {
    const cap = 1024;
    const repeated = `${LONG}-`.repeat(20);
    const filler = "f".repeat(cap - repeated.length);
    const text = repeated + filler + "b".repeat(redactionReach([LONG]) - 10) + LONG;
    const r = await spawnCaptured(process.execPath, nodeWritingBoth(text, text), {
      env: ENV,
      timeoutMs: 10_000,
      redact: [LONG],
      maxOutputBytes: cap,
    });
    expectAbsent(r.stdout, LONG.slice(0, 10), "standard output");
    expectAbsent(r.stderr, LONG.slice(0, 10), "standard error");
    expect(r.stdout).toBe(`${MARKER}-`.repeat(20) + filler);
    expect(r.stderr).toBe(`${MARKER}-`.repeat(20) + filler);
    expect(r.redacted).toBe(true);
  });

  it("a document that ends at the cap is still read as one", async () => {
    const doc = JSON.stringify({ data: JSON.stringify({ token: QUOTED }) });
    const r = await spawnCaptured(process.execPath, nodeWritingBoth(`${doc}\n{"next":1}`, ""), {
      env: ENV,
      timeoutMs: 10_000,
      redact: [QUOTED],
      maxOutputBytes: Buffer.byteLength(doc, "utf8"),
    });
    expectAbsent(r.stdout, QUOTED.slice(3), "standard output");
    expect(r.stdout).toBe(JSON.stringify({ data: JSON.stringify({ token: MARKER }) }));
    expect(r.truncated).toBe(true);
    expect(r.redacted).toBe(true);
  });

  it("a character the cap cuts still reads U+FFFD where nothing is redacted", async () => {
    const r = await spawnCaptured(
      process.execPath,
      nodeWritingBoth("ab\u20accd", "ab\u{1f511}cd"),
      {
        env: ENV,
        timeoutMs: 10_000,
        redact: [WIDE],
        maxOutputBytes: 3,
      },
    );
    expect(r.stdout).toBe("ab\ufffd");
    expect(r.stderr).toBe("ab\ufffd");
    expect(r.truncated).toBe(true);
    expect(r.redacted).toBe(false);
  });
});

describe("spawnCaptured — redactFailed", () => {
  it("a run that ends with exit 0 is redacted of redact alone", async () => {
    const r = await spawnCaptured(process.execPath, nodeWritingBoth(`out=${WIDE}`, `err=${WIDE}`), {
      env: ENV,
      timeoutMs: 10_000,
      redact: [],
      redactFailed: [WIDE],
    });
    expect(r.exit_code).toBe(0);
    expect(r.stdout === `out=${WIDE}`).toBe(true);
    expect(r.stderr === `err=${WIDE}`).toBe(true);
    expect(r.redacted).toBe(false);
  });

  it("a run that ends with another exit code is redacted of both lists, the slack measured over both", async () => {
    const first = ".".repeat(CAP - 1);
    const longest = capForms(WIDE)
      .map((form) => form.text)
      .reduce((x, y) => (y.length > x.length ? y : x));
    const r = await spawnCaptured(
      process.execPath,
      nodeWritingBoth(`${first}${longest},behind`, `err=${WIDE} ${SECRET}`, 3),
      {
        env: ENV,
        timeoutMs: 10_000,
        redact: [SECRET],
        redactFailed: [WIDE],
        maxOutputBytes: CAP,
      },
    );
    expect(r.exit_code).toBe(3);
    expectAbsent(r.stderr, WIDE, "standard error");
    expectAbsent(r.stderr, SECRET, "standard error");
    expect(r.stdout === first + MARKER).toBe(true);
    expect(r.stderr).toBe(`err=${MARKER} ${MARKER}`);
    expect(r.redacted).toBe(true);
  });
});
