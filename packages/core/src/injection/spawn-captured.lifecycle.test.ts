import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { isAlive, leashedHold, untilGone, untilWritten } from "./__fixtures__/spawn-children.js";
import { spawnCaptured, spawnDuplex } from "./spawn-captured.js";
import type { SpawnCapturedResult } from "./spawn-captured.js";

/**
 * The timeout killed only the immediate child (no process group, no job
 * object) and the promise settled only from `'close'` — which Node emits once
 * every stdio stream is closed. A grandchild that inherited stdout/stderr keeps
 * them open, so the promise stayed pending with no second timer: the caller's
 * `finally` never ran (plaintext left unwiped, ephemeral ssh-agent socket and
 * identity temp files never disposed) and the request never returned.
 */

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-spawn-lifecycle-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/**
 * Child that spawns a grandchild inheriting its stdio, then behaves as told.
 * `escape` detaches and unrefs the grandchild so the child can exit while the
 * grandchild still holds the inherited pipes — the shape that stalled `'close'`.
 * `pidPath` makes the child write the grandchild's pid the moment it exists,
 * before any kill can land. `grandchildDoes` runs in the grandchild ahead of its hold.
 */
function grandchildScript(opts: {
  holdMs: number;
  grandchildDoes?: string;
  pidPath?: string;
  parentWaits: boolean;
  escape?: boolean;
}): string {
  return `
    const { spawn } = require("node:child_process");
    const gc = spawn(process.execPath, ["-e", ${JSON.stringify(`${opts.grandchildDoes ?? ""} ${leashedHold(dir, opts.holdMs)}`)}], {
      stdio: "inherit",
      windowsHide: true,
      detached: ${opts.escape ? "true" : "false"},
    });
    ${opts.escape ? "gc.unref();" : ""}
    ${opts.pidPath ? `const fs = require("node:fs"); fs.writeFileSync(${JSON.stringify(`${opts.pidPath}.tmp`)}, String(gc.pid)); fs.renameSync(${JSON.stringify(`${opts.pidPath}.tmp`)}, ${JSON.stringify(opts.pidPath)});` : ""}
    console.log("child-done");
    ${opts.parentWaits ? leashedHold(dir, 60_000) : ""}
  `;
}

/**
 * Far beyond every settlement bound (a 5 s timeout plus up to 42 s of win32
 * taskkill wait and sweep): a grandchild alive after settlement escaped the
 * kill, one that is gone was killed — it cannot have exited on its own.
 */
const GRANDCHILD_HOLD_MS = 120_000;

describe("spawnCaptured lifecycle", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("pins the vulnerability: a surviving grandchild cannot hold the promise open", async () => {
    const pidFile = join(dir, "grandchild.pid");
    const result = await spawnCaptured(
      process.execPath,
      [
        "-e",
        grandchildScript({ holdMs: 8_000, pidPath: pidFile, parentWaits: false, escape: true }),
      ],
      { env: {}, timeoutMs: 20_000 },
    );
    const pid = Number(readFileSync(pidFile, "utf8"));

    // The child exits immediately; only the grandchild's inherited pipe is
    // still open. Settlement must follow the child's exit, not the pipe.
    expect(result.exit_code).toBe(0);
    expect(result.stdout).toContain("child-done");
    expect(result.timed_out).toBe(false);
    expect(pid).toBeGreaterThan(0);
    expect(isAlive(pid)).toBe(true);
  }, 25_000);

  // Discriminating only if the grandchild exists when the timeout fires (on
  // win32 `taskkill /T`'s descendant snapshot is taken once — the
  // spawn-during-kill window is the descendant sweep's to close, pinned in
  // descendant-sweep.test.ts and spawn-captured.sweep.test.ts, not here); the
  // 5 s timeout fires on a faked clock advanced only once the pid file exists,
  // so the child's boot and its spawn are inside by construction. Survival is
  // pinned by liveness after settlement, not by a marker on the grandchild's
  // own clock, which raced taskkill's delivery under load: the grandchild holds far
  // longer than any settlement bound, so one alive here escaped the kill
  // whatever the delivery latency, and one gone was killed. On win32 a
  // non-detached grandchild sits in the child's libuv job object, which ends
  // it with the child whether or not taskkill's /T reached it (probed); the
  // /T-only shape is a detached grandchild, the sweep's case.
  // On POSIX the group signal is the whole mechanism.
  it("the timeout kills the whole process tree, not just the direct child", async () => {
    await spawnCaptured(process.execPath, ["-e", ""], { env: {}, timeoutMs: 10_000 });
    const pidFile = join(dir, "grandchild.pid");
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const pending = spawnCaptured(
      process.execPath,
      ["-e", grandchildScript({ holdMs: GRANDCHILD_HOLD_MS, pidPath: pidFile, parentWaits: true })],
      { env: {}, timeoutMs: 5_000 },
    );
    let pid: number;
    try {
      await untilWritten(pidFile, pending, 10_000);

      // Written by the child the moment it spawned the grandchild, well before
      // the 5 s kill: a missing file is a child that never got that far — a
      // different failure from a survivor.
      pid = Number(readFileSync(pidFile, "utf8"));
      expect(pid).toBeGreaterThan(0);

      await vi.advanceTimersByTimeAsync(5_000);
      await vi.advanceTimersByTimeAsync(2_000); // KILL_SETTLE_MS (spawn-captured.ts): the backstop must fire, so a surviving descendant reds at untilGone
      const result = await pending;

      expect(result.timed_out).toBe(true);
    } finally {
      await vi.runAllTimersAsync();
      await pending;
      vi.useRealTimers();
    }

    await expect(untilGone(pid)).resolves.toBe(true);
    // Budget: a 10 s warm-up bound + a 10 s marker bound + the real kill + a 10 s poll;
    // the product's own bounds are faked here.
  }, 60_000);

  it("control: an ordinary command still returns its full output and exit code", async () => {
    const result = await spawnCaptured(
      process.execPath,
      ["-e", "process.stdout.write('out'); process.stderr.write('err'); process.exit(3);"],
      { env: {}, timeoutMs: 10_000 },
    );

    expect(result.exit_code).toBe(3);
    expect(result.stdout).toBe("out");
    expect(result.stderr).toBe("err");
    expect(result.timed_out).toBe(false);
    expect(result.spawn_failed).toBe(false);
  }, 15_000);

  it("control: a timed-out child with no grandchild still reports its capture", async () => {
    await spawnCaptured(process.execPath, ["-e", ""], { env: {}, timeoutMs: 10_000 });
    const written = join(dir, "written");
    const script = `process.stdout.write("before", () => require("node:fs").writeFileSync(${JSON.stringify(written)}, "")); setTimeout(() => {}, 20000);`;
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const pending = spawnCaptured(process.execPath, ["-e", script], { env: {}, timeoutMs: 300 });
    try {
      await untilWritten(written, pending, 10_000);
      await vi.advanceTimersByTimeAsync(300);
      const result = await pending;

      expect(result.timed_out).toBe(true);
      expect(result.stdout).toContain("before");
      expect(result.spawn_failed).toBe(false);
    } finally {
      await vi.runAllTimersAsync();
      await pending;
      vi.useRealTimers();
    }
    // Times a child out, so on win32 its settlement waits for the descendant
    // sweep — up to timeout + 42 s, `spawnCaptured`'s own win32 worst case
    // (a 15 s budget lost to the 20 s helper bound on windows-latest, 18b58b9).
  }, 60_000);

  it("control: a failed spawn still settles as spawn_failed", async () => {
    const result = await spawnCaptured(join(dir, "does-not-exist"), [], {
      env: {},
      timeoutMs: 5_000,
    });

    expect(result.spawn_failed).toBe(true);
    expect(result.exit_code).toBeNull();
  }, 15_000);
});

/** More than a pipe holds, so that the write's callback waits for a reader. */
const LATE_BYTES = 1024 * 1024;

const ENTRY_POINTS: [string, (script: string) => Promise<SpawnCapturedResult>][] = [
  [
    "spawnCaptured",
    (script) => spawnCaptured(process.execPath, ["-e", script], { env: {}, timeoutMs: 20_000 }),
  ],
  [
    "spawnDuplex",
    async (script) =>
      (await spawnDuplex(process.execPath, ["-e", script], { env: {}, timeoutMs: 20_000 })).settled,
  ],
];

/**
 * The processes and pipes that keep this process alive: an unreferenced one is not listed. A
 * closed one is until the turn after its `close`, hence the two immediates.
 */
async function heldHandles(): Promise<string[]> {
  for (let turn = 0; turn < 2; turn++) await new Promise<void>((r) => setImmediate(r));
  return process
    .getActiveResourcesInfo()
    .filter((name) => name === "ProcessWrap" || name === "PipeWrap")
    .sort();
}

/**
 * Ends the row once its grandchild has: the `afterEach` ahead of this removes the leash's
 * directory. A pipe it still held would stand in the next row's baseline and hide one of its own.
 */
function endWithGrandchild(pid: number): void {
  onTestFinished(async () => {
    expect(await untilGone(pid)).toBe(true);
  });
}

describe.each(ENTRY_POINTS)("%s — a grandchild that outlives the settlement", (_name, run) => {
  it("the settled run keeps this process alive with none of its child's handles", async () => {
    const up = join(dir, "up");
    const go = join(dir, "go");
    const first = run(
      `const fs = require("node:fs"); fs.writeFileSync(${JSON.stringify(up)}, ""); setInterval(() => { if (fs.existsSync(${JSON.stringify(go)})) process.exit(0); }, 20); ${leashedHold(dir, 60_000)}`,
    );
    await untilWritten(up, first, 10_000);
    const running = await heldHandles();
    writeFileSync(go, "");
    await first;
    const before = await heldHandles();
    // Else a node that names the handles otherwise would compare two empty lists below.
    expect(running).toEqual([...before, "PipeWrap", "PipeWrap", "PipeWrap", "ProcessWrap"].sort());

    const pidFile = join(dir, "grandchild.pid");
    const result = await run(
      grandchildScript({
        holdMs: GRANDCHILD_HOLD_MS,
        pidPath: pidFile,
        parentWaits: false,
        escape: true,
      }),
    );

    const pid = Number(readFileSync(pidFile, "utf8"));
    endWithGrandchild(pid);

    expect(result).toMatchObject({ exit_code: 0, timed_out: false });
    expect(await heldHandles()).toEqual(before);
    expect(isAlive(pid)).toBe(true);
  }, 50_000);

  it("control: what it writes after the settlement is still read", async () => {
    const go = join(dir, "go");
    const outcome = join(dir, "outcome");
    const pidFile = join(dir, "grandchild.pid");
    const grandchildDoes = `
      const fs = require("node:fs");
      const told = {};
      const tell = (name) => (err) => {
        told[name] = err ? err.code : "read";
        if (Object.keys(told).length < 2) return;
        fs.writeFileSync(${JSON.stringify(`${outcome}.tmp`)}, JSON.stringify(told));
        fs.renameSync(${JSON.stringify(`${outcome}.tmp`)}, ${JSON.stringify(outcome)});
      };
      const look = setInterval(() => {
        if (!fs.existsSync(${JSON.stringify(go)})) return;
        clearInterval(look);
        for (const name of ["stdout", "stderr"]) {
          process[name].on("error", () => {});
          process[name].write(Buffer.alloc(${String(LATE_BYTES)}, "a"), tell(name));
        }
      }, 20);
    `;
    const result = await run(
      grandchildScript({
        holdMs: GRANDCHILD_HOLD_MS,
        pidPath: pidFile,
        grandchildDoes,
        parentWaits: false,
        escape: true,
      }),
    );
    endWithGrandchild(Number(readFileSync(pidFile, "utf8")));
    expect(result).toMatchObject({ exit_code: 0, timed_out: false });

    writeFileSync(go, "");
    await untilWritten(outcome, new Promise<never>(() => undefined), 10_000);

    expect(JSON.parse(readFileSync(outcome, "utf8"))).toEqual({ stdout: "read", stderr: "read" });
  }, 50_000);
});
