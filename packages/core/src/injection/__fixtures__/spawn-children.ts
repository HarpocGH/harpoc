import { existsSync, watch } from "node:fs";
import { dirname } from "node:path";
import { expect } from "vitest";
import { spawnDuplex } from "../spawn-captured.js";
import type { DuplexChild, SpawnCapturedResult } from "../spawn-captured.js";

export const STDIN_ECHO_SCRIPT = "process.stdin.pipe(process.stdout)";

const NODE = process.execPath;
const ECHO = ["-e", STDIN_ECHO_SCRIPT];

export const isAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // Gone only on ESRCH. EPERM is a process that exists but is not ours
    // (never one this test spawned), and any other errno is a state the poll
    // must report as alive, so an unexpected answer reds the pin rather than
    // passing it. A POSIX zombie answers kill(0) and so reads alive until it
    // is reaped — a dead child's grandchild is reparented and reaped at once.
    return (err as NodeJS.ErrnoException).code !== "ESRCH";
  }
};

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export async function untilGone(pid: number, deadlineMs = 10_000): Promise<boolean> {
  const deadline = Date.now() + deadlineMs;
  while (isAlive(pid)) {
    if (Date.now() >= deadline) return false;
    await sleep(250);
  }
  return true;
}

/**
 * The 256 byte values in order, 256 times, then `e2 82 ac` and `f0 9f 98 80`, in three
 * writes cut after `e2 82` and after `f0 9f 98`.
 */
export function binaryWrites(): Buffer[] {
  const values = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  const whole = Buffer.concat([
    ...Array.from({ length: 256 }, () => values),
    Buffer.from([0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80]),
  ]);
  const afterE282 = 256 * 256 + 2;
  const afterF09F98 = afterE282 + 4;
  return [
    whole.subarray(0, afterE282),
    whole.subarray(afterE282, afterF09F98),
    whole.subarray(afterF09F98),
  ];
}

export function consume(d: DuplexChild): Buffer[] {
  const got: Buffer[] = [];
  d.onData((chunk) => got.push(chunk));
  return got;
}

export async function binaryBothWays(
  env: Record<string, string>,
  isolation: {
    fsIsolation?: boolean;
    networkIsolation?: boolean;
  },
): Promise<SpawnCapturedResult> {
  const d = await spawnDuplex(NODE, ECHO, { env, timeoutMs: 20_000, ...isolation });
  const got = consume(d);
  const writes = binaryWrites();
  const copy = Buffer.concat(writes);
  for (const chunk of writes) await d.write(chunk);
  d.end();
  const r = await d.settled;
  expect(Buffer.concat(got).equals(copy)).toBe(true);
  expect(r).toMatchObject({ exit_code: 0, stdout: "", truncated: false });
  return r;
}

export const STDIN_OPEN_PIPE_SCRIPT =
  'let seen = "open"; process.stdin.on("data", () => { seen = "data"; }); process.stdin.on("end", () => { seen = "end"; }); setTimeout(() => { process.stdout.write(seen); process.exit(0); }, 500);';

/**
 * The child's marker — the empty file its stdout write's callback creates, so "before" is in the
 * pipe, or the pid file renamed into place whole — rejected when the spawn settles first or after
 * `boundMs` on `setInterval`, which no row fakes.
 */
export function untilWritten(
  path: string,
  spawned: Promise<unknown>,
  boundMs: number,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const watcher = watch(dirname(path), () => {
      if (existsSync(path)) end();
    });
    const bound = setInterval(() => {
      if (existsSync(path)) end();
      else end(new Error(`the child's marker did not appear within ${String(boundMs)} ms`));
    }, boundMs);
    const end = (err?: Error): void => {
      watcher.close();
      clearInterval(bound);
      if (err) reject(err);
      else resolve();
    };
    const settled = (): void => {
      if (existsSync(path)) end();
      else end(new Error("the spawn settled before the child's marker appeared"));
    };
    void spawned.then(settled, settled);
    if (existsSync(path)) end();
  });
}
