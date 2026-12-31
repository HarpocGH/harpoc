import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { vaultText } from "@harpoc/shared";
import { allZero, expectAbsent, watchUnhandled } from "@harpoc/test-utils";
import { MARKER, capCases, capForms, chunked } from "./__fixtures__/cap-walk.js";
import { withUnref } from "./__fixtures__/spawn-children.js";
import { spawnCaptured, spawnDuplex } from "./spawn-captured.js";
import type { SpawnCapturedOptions, SpawnCapturedResult } from "./spawn-captured.js";
import { forceJobWrapperUnavailableForTests } from "./win32-job-wrapper.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn() };
});

const spawnMock = vi.mocked(spawn);

const WIDE = "Zq7\u20ac\u00fc\u{1f511}9x";
const WIDE_EDGES = "\u20ack3y-p\u00e4ssw\u{1f511}";
const OTHER = "s3cret-value";
const UNPAIRED = "a\ud800b";
const CAP = 256;

const WALKS = [WIDE, WIDE_EDGES].flatMap((value, index) =>
  capForms(value).map((form) => ({
    title: `${form.name} form of value ${String(index + 1)}`,
    value,
    form,
  })),
);

type FakeChild = EventEmitter & {
  pid: undefined;
  kill: () => boolean;
  stdin: PassThrough;
  stdout: EventEmitter;
  stderr: EventEmitter;
};

/** Without a pid, so the tree kill is the direct `kill` on every tier and no process is signalled. */
function fakeChild(): FakeChild {
  return Object.assign(withUnref(new EventEmitter()), {
    pid: undefined,
    kill: () => true,
    stdin: withUnref(new PassThrough()),
    stdout: withUnref(new EventEmitter()),
    stderr: withUnref(new EventEmitter()),
  });
}

interface Streams {
  stdout?: Buffer[];
  stderr?: Buffer[];
}

function write(child: FakeChild, streams: Streams): void {
  for (const chunk of streams.stdout ?? []) child.stdout.emit("data", chunk);
  for (const chunk of streams.stderr ?? []) child.stderr.emit("data", chunk);
}

/** The next spawned child writes `streams` and ends as told once the seam has wired it. */
function nextChild(streams: Streams, code: number | null = 0, signal: string | null = null): void {
  spawnMock.mockImplementationOnce(() => {
    const child = fakeChild();
    queueMicrotask(() => {
      write(child, streams);
      child.emit("exit", code, signal);
      child.emit("close", code, signal);
    });
    return child as unknown as ChildProcess;
  });
}

function capture(
  streams: Streams,
  opts: Partial<SpawnCapturedOptions>,
  code: number | null = 0,
  signal: string | null = null,
): Promise<SpawnCapturedResult> {
  nextChild(streams, code, signal);
  return spawnCaptured("payload", [], { env: {}, timeoutMs: 60_000, maxOutputBytes: CAP, ...opts });
}

beforeEach(() => {
  forceJobWrapperUnavailableForTests(vaultText`test: a fake child`);
});

afterEach(() => {
  vi.useRealTimers();
  forceJobWrapperUnavailableForTests(null);
  spawnMock.mockReset();
});

describe.each(["stdout", "stderr"] as const)(
  "spawnCaptured — a value walked across the cap on %s",
  (stream) => {
    const other = stream === "stdout" ? "stderr" : "stdout";

    it.each(WALKS)(
      "the $title leaves one whole marker and nothing behind it at every offset",
      async ({ value, form }) => {
        const wrong: string[] = [];
        for (const walked of capCases(form, CAP)) {
          const chunks = chunked(walked.bytes, 7);
          const r = await capture(stream === "stdout" ? { stdout: chunks } : { stderr: chunks }, {
            redact: [value],
          });
          if (
            r[stream] !== walked.text ||
            r[other] !== "" ||
            r.redacted !== walked.redacted ||
            !r.truncated
          ) {
            wrong.push(walked.label);
          }
        }
        expect(wrong).toEqual([]);
      },
    );
  },
);

describe("spawnCaptured — the cap on each stream", () => {
  it("cuts each stream on its own: a value across the cap of one, a value in front of the cap of the other", async () => {
    const first = ".".repeat(CAP - 1);
    const r = await capture(
      {
        stdout: [Buffer.from(`${first}${WIDE},behind`, "utf8")],
        stderr: [Buffer.from(`err=${OTHER}`, "utf8")],
      },
      { redact: [WIDE, OTHER] },
    );
    expectAbsent(r.stderr, OTHER, "standard error");
    expect(r.stdout === first + MARKER).toBe(true);
    expect(r.stderr).toBe(`err=${MARKER}`);
    expect(r.truncated).toBe(true);
    expect(r.redacted).toBe(true);
  });

  it("flags neither stream where the only value lies behind the cap of one and the other holds none", async () => {
    const front = ".".repeat(CAP);
    const r = await capture(
      { stdout: [Buffer.from(front + WIDE, "utf8")], stderr: [Buffer.from("plain", "utf8")] },
      { redact: [WIDE] },
    );
    expectAbsent(r.stdout, WIDE.slice(0, 3), "standard output");
    expect(r.stdout).toBe(front);
    expect(r.stderr).toBe("plain");
    expect(r.truncated).toBe(true);
    expect(r.redacted).toBe(false);
  });

  it("spawnDuplex's standard error takes the same cut", async () => {
    const first = ".".repeat(CAP - 1);
    nextChild({ stderr: [Buffer.from(`${first}${WIDE},behind`, "utf8")] });
    const duplex = await spawnDuplex("payload", [], {
      env: {},
      timeoutMs: 60_000,
      maxOutputBytes: CAP,
      redact: [WIDE],
    });
    const r = await duplex.settled;
    expect(r.stderr === first + MARKER).toBe(true);
    expect(r.stdout).toBe("");
    expect(r.truncated).toBe(true);
    expect(r.redacted).toBe(true);
  });
});

describe("spawnCaptured — redactFailed", () => {
  const longest = capForms(WIDE)
    .map((form) => form.text)
    .reduce((a, b) => (b.length > a.length ? b : a));
  const first = ".".repeat(CAP - 1);
  const streams: Streams = {
    stdout: [Buffer.from(`${first}${longest},behind`, "utf8")],
    stderr: [Buffer.from(`err=${WIDE} ${OTHER}`, "utf8")],
  };
  const lists = { redact: [OTHER], redactFailed: [WIDE] };

  it("a run that ends with exit 0 is redacted of redact alone", async () => {
    const r = await capture(streams, lists);
    expect(r.exit_code).toBe(0);
    expect(r.stdout === (first + longest).slice(0, CAP)).toBe(true);
    expect(r.stderr === `err=${WIDE} ${MARKER}`).toBe(true);
    expect(r.redacted).toBe(true);
  });

  it.each([
    ["another exit code", 3, null],
    ["a signal", null, "SIGTERM"],
  ] as const)(
    "a run that ends with %s is redacted of both lists, the slack measured over both",
    async (_title, code, signal) => {
      const r = await capture(streams, lists, code, signal);
      expectAbsent(r.stderr, WIDE, "standard error");
      expectAbsent(r.stderr, OTHER, "standard error");
      expect(r.exit_code).toBe(code);
      expect(r.stdout === first + MARKER).toBe(true);
      expect(r.stderr).toBe(`err=${MARKER} ${MARKER}`);
      expect(r.redacted).toBe(true);
    },
  );

  it("a run that timed out is redacted of both lists though its child then exits 0", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const child = fakeChild();
    let markSpawned: () => void = () => undefined;
    const spawned = new Promise<void>((resolve) => {
      markSpawned = resolve;
    });
    spawnMock.mockImplementationOnce(() => {
      markSpawned();
      return child as unknown as ChildProcess;
    });
    const run = spawnCaptured("payload", [], {
      env: {},
      timeoutMs: 1_000,
      maxOutputBytes: CAP,
      ...lists,
    });
    await spawned;
    write(child, streams);
    await vi.advanceTimersByTimeAsync(1_000);
    child.emit("exit", 0, null);
    child.emit("close", 0, null);
    const r = await run;
    expectAbsent(r.stderr, WIDE, "standard error");
    expectAbsent(r.stderr, OTHER, "standard error");
    expect(r.exit_code).toBe(null);
    expect(r.timed_out).toBe(true);
    expect(r.spawn_failed).toBe(false);
    expect(r.stdout === first + MARKER).toBe(true);
    expect(r.stderr).toBe(`err=${MARKER} ${MARKER}`);
    expect(r.redacted).toBe(true);
  });
});

describe("spawnCaptured — a value the redaction cannot encode", () => {
  it.each([
    { list: "redact", lists: { redact: [UNPAIRED] } },
    { list: "redactFailed", lists: { redactFailed: [UNPAIRED] } },
  ])(
    "in $list: spawnCaptured rejects before a child starts, zeroes its input, and nothing goes unhandled",
    async ({ lists }) => {
      nextChild({ stdout: [Buffer.from("out", "utf8")] }, 1);
      const stdin = Buffer.from("input", "utf8");
      const watch = watchUnhandled();
      try {
        let thrown: unknown;
        try {
          await spawnCaptured("payload", [], { env: {}, timeoutMs: 60_000, stdin, ...lists });
        } catch (err) {
          thrown = err;
        }
        expect(thrown).toBeInstanceOf(URIError);
        expect(spawnMock).toHaveBeenCalledTimes(0);
        expect(allZero(stdin)).toBe(true);
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(watch.rejections).toEqual([]);
        expect(watch.exceptions).toEqual([]);
      } finally {
        watch.stop();
      }
    },
  );

  it("spawnDuplex rejects before a child starts", async () => {
    nextChild({ stderr: [Buffer.from("err", "utf8")] }, 1);
    let thrown: unknown;
    try {
      await spawnDuplex("payload", [], { env: {}, timeoutMs: 60_000, redact: [UNPAIRED] });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(URIError);
    expect(spawnMock).toHaveBeenCalledTimes(0);
  });
});
