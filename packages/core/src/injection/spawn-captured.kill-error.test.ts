import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { vaultText } from "@harpoc/shared";
import { withUnref } from "./__fixtures__/spawn-children.js";
import { sweepDescendants } from "./descendant-sweep.js";
import { spawnCaptured } from "./spawn-captured.js";
import { forceJobWrapperUnavailableForTests } from "./win32-job-wrapper.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn() };
});

vi.mock("./descendant-sweep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./descendant-sweep.js")>();
  return { ...actual, sweepDescendants: vi.fn() };
});

const spawnMock = vi.mocked(spawn);
const sweepMock = vi.mocked(sweepDescendants);
const win32 = process.platform === "win32";

/** Never signalled: `process.kill` is a spy, taskkill a fake and the sweep a mock. */
const FAKE_PID = 4242;

/** The settle bound past the deadline of `isolation-spawn.md`: 42 s on win32, 2 s on POSIX. */
const KILL_SETTLE_BOUND_MS = win32 ? 42_000 : 2_000;

type Unreferenced = { unref: Mock<() => void> };

type FakeChild = EventEmitter &
  Unreferenced & {
    pid: number | undefined;
    kill: Mock<ChildProcess["kill"]>;
    stdin: PassThrough & Unreferenced;
    stdout: PassThrough & Unreferenced;
    stderr: PassThrough & Unreferenced;
  };

function fakeChild(pid: number | undefined): FakeChild {
  return Object.assign(withUnref(new EventEmitter()), {
    pid,
    kill: vi.fn<ChildProcess["kill"]>(() => true),
    stdin: withUnref(new PassThrough()),
    stdout: withUnref(new PassThrough()),
    stderr: withUnref(new PassThrough()),
  });
}

function failedTaskkill(): ChildProcess {
  const helper = Object.assign(new EventEmitter(), {
    kill: vi.fn<ChildProcess["kill"]>(() => true),
  });
  queueMicrotask(() => helper.emit("close", 1, null));
  return helper as unknown as ChildProcess;
}

function killError(): Error {
  return Object.assign(new Error("kill EPERM"), { code: "EPERM" });
}

function failingKill(): boolean {
  child.emit("error", killError());
  return false;
}

async function settledWithin(run: Promise<unknown>, ms: number): Promise<boolean> {
  await vi.advanceTimersByTimeAsync(ms);
  const tick = Symbol("tick");
  return (await Promise.race([run, Promise.resolve(tick)])) !== tick;
}

let child: FakeChild;
let spawned: Promise<void>;
let groupKill: MockInstance<typeof process.kill>;

beforeEach(() => {
  forceJobWrapperUnavailableForTests(vaultText`test: a fake child`);
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  child = fakeChild(FAKE_PID);
  let markSpawned: () => void = () => undefined;
  spawned = new Promise<void>((resolve) => {
    markSpawned = resolve;
  });
  spawnMock.mockImplementation((command: string) => {
    if (command.toLowerCase().endsWith("taskkill.exe")) return failedTaskkill();
    markSpawned();
    return child as unknown as ChildProcess;
  });
  sweepMock.mockResolvedValue({ killed: 0, failed: false });
  groupKill = vi.spyOn(process, "kill").mockImplementation(() => {
    throw killError();
  });
});

afterEach(() => {
  groupKill.mockRestore();
  vi.useRealTimers();
  forceJobWrapperUnavailableForTests(null);
  spawnMock.mockReset();
  sweepMock.mockReset();
});

describe("spawnCaptured — the child's error event", () => {
  it("a kill that fails at the deadline settles at the backstop as a timeout, not as a failed spawn", async () => {
    child.kill.mockImplementation(failingKill);
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(child.kill).toHaveBeenCalledWith("SIGKILL");
    expect(groupKill.mock.calls).toEqual(win32 ? [] : [[-FAKE_PID, "SIGKILL"]]);
    expect(await settledWithin(run, 0)).toBe(false);
    expect(await settledWithin(run, KILL_SETTLE_BOUND_MS)).toBe(true);
    const result = await run;
    expect(result).toMatchObject({
      exit_code: null,
      timed_out: true,
      spawn_failed: false,
      signal: "SIGKILL",
    });
  });

  it("an error after the spawn and before the exit settles at the exit", async () => {
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    child.emit("spawn");
    child.emit("error", new Error("x"));
    expect(await settledWithin(run, 0)).toBe(false);
    child.emit("exit", 0, null);
    child.emit("close", 0, null);
    expect(await run).toMatchObject({ exit_code: 0, spawn_failed: false, timed_out: false });
  });

  it("a second error throws nothing and settles once", async () => {
    child.kill.mockImplementation(failingKill);
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(child.kill).toHaveBeenCalledTimes(1);
    expect(() => child.emit("error", killError())).not.toThrow();
    expect(await settledWithin(run, KILL_SETTLE_BOUND_MS)).toBe(true);
    const result = await run;
    expect(result.timed_out).toBe(true);
    expect(child.kill).toHaveBeenCalledTimes(1);
  });

  it("an error from a child without a pid is a failed spawn", async () => {
    child = fakeChild(undefined);
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    child.emit("error", Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" }));
    expect(await settledWithin(run, 0)).toBe(true);
    expect(await run).toMatchObject({
      exit_code: null,
      spawn_failed: true,
      timed_out: false,
      signal: null,
    });
    expect(child.kill).toHaveBeenCalledTimes(0);
  });

  // The taskkill tier and its sweep are win32's alone; POSIX signals the group and sweeps nothing.
  it.runIf(win32)("on the taskkill tier the sweep runs after a failed kill", async () => {
    child.kill.mockImplementation(failingKill);
    sweepMock.mockResolvedValue({ killed: 1, failed: false });
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    expect(await settledWithin(run, 1_000 + KILL_SETTLE_BOUND_MS)).toBe(true);
    const result = await run;
    expect(result).toMatchObject({
      timed_out: true,
      spawn_failed: false,
      tree_kill: "taskkill",
      descendant_sweep: { killed: 1, failed: true },
    });
    expect(spawnMock).toHaveBeenCalledWith(
      expect.stringMatching(/taskkill\.exe$/i),
      ["/pid", String(FAKE_PID), "/T", "/F"],
      expect.anything(),
    );
    expect(child.kill).toHaveBeenCalledWith("SIGKILL");
    expect(sweepMock).toHaveBeenCalledTimes(1);
    expect(sweepMock.mock.calls[0]?.[0]).toBe(FAKE_PID);
  });
});

describe("spawnCaptured — a child the kill did not end", () => {
  it("is unreferenced with its three open streams at the settlement, not before, and none is destroyed or ended", async () => {
    const streams = [child.stdin, child.stdout, child.stderr];
    const calls = (): number[] =>
      [child, ...streams].map((handle) => handle.unref.mock.calls.length);
    child.kill.mockImplementation(failingKill);
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    expect(await settledWithin(run, 1_000)).toBe(false);
    expect(calls()).toEqual([0, 0, 0, 0]);
    expect(await settledWithin(run, KILL_SETTLE_BOUND_MS)).toBe(true);
    expect(calls()).toEqual([1, 1, 1, 1]);
    expect(streams.map((stream) => stream.destroyed)).toEqual([false, false, false]);
    expect(child.stdin.writableEnded).toBe(false);
  });
});

describe("spawnCaptured — a child whose unref throws", () => {
  it("settles its run nevertheless, and the throw leaves by the child's close event", async () => {
    child.unref.mockImplementation(() => {
      throw new Error("no unref");
    });
    const run = spawnCaptured("payload", [], { timeoutMs: 1_000, env: {} });
    await spawned;
    child.emit("exit", 0, null);
    expect(() => child.emit("close", 0, null)).toThrow("no unref");
    expect(await settledWithin(run, 0)).toBe(true);
    expect(await run).toMatchObject({ exit_code: 0, spawn_failed: false, timed_out: false });
  });
});
