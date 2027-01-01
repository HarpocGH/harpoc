import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import type { Socket } from "node:net";
import { MAX_PROCESS_OUTPUT_BYTES, VaultError } from "@harpoc/shared";
import { system32Path } from "../win32-paths.js";
import { CappedOutput } from "./capped-output.js";
import { sweepDescendants } from "./descendant-sweep.js";
import type { DescendantSweepResult } from "./descendant-sweep.js";
import type { FsIsolationMechanism } from "./fs-isolation.js";
import { requireIsolation } from "./isolation.js";
import type { NetworkIsolationMechanism } from "./network-isolation.js";
import { redactValues, redactionReach } from "./output-sanitizer.js";
import { isJobWrapperFailure, wrapInJob } from "./win32-job-wrapper.js";
import type { TreeKillMechanism } from "./win32-job-wrapper.js";

/**
 * Raw result of a captured subprocess spawn, before mapping to a context result.
 * `spawn_failed` covers a synchronous spawn throw, an `error` from a child that
 * never got a pid, a pre-aborted signal and the wrapper's own failure; the
 * caller decides which ErrorCode to surface.
 */
export interface SpawnCapturedResult {
  exit_code: number | null;
  stdout: string;
  stderr: string;
  timed_out: boolean;
  truncated: boolean;
  signal: string | null;
  spawn_failed: boolean;
  /** True when the credential redaction changed stdout or stderr. */
  redacted: boolean;
  /** Set when the spawn ran inside the network-isolation wrapper. */
  isolation_mechanism?: NetworkIsolationMechanism;
  /** Set when the spawn ran inside the filesystem-isolation wrapper. */
  fs_isolation_mechanism?: FsIsolationMechanism;
  /**
   * Set only when the win32 descendant sweep ran after a timed-out spawn: the
   * survivors it killed and whether it failed open — a listing failure, a
   * helper at its bound, the whole sweep at its bound, a rejected sweep, or a
   * child whose exit had still not landed when the spawn settled (the settle
   * backstop starts the sweep itself; a kill the vault never saw take is
   * unconfirmed, whatever the sweep found). Absent on POSIX, on a normal exit
   * and on a spawn failure.
   */
  descendant_sweep?: { killed: number; failed: boolean };
  /**
   * The tier a win32 spawn ran under: `job` — inside the vault's
   * kill-on-close job wrapper, a timeout kill taking the whole tree with no
   * taskkill, listing or sweep; `taskkill` — today's taskkill + descendant
   * sweep path, because the wrapper was unavailable on this host. Set on every
   * win32 result, the normal exit and the spawn failure included; absent on POSIX.
   */
  tree_kill?: TreeKillMechanism;
  /**
   * Present only when the policy's `strict_tree_exit` applied to this spawn:
   * on win32 the job closed on the whole tree at the
   * child's exit; on POSIX its process group was killed after it. Absent
   * otherwise, on every platform.
   */
  strict_tree_exit?: true;
}

export interface SpawnCapturedOptions {
  env: Record<string, string>;
  cwd?: string;
  timeoutMs: number;
  /** Secret strings whose raw value and common encodings are stripped from output. */
  redact?: string[];
  /**
   * Stripped as well from the output of a run that did not end with exit 0: a caller that
   * reads a successful run's output itself under a shorter `redact` hands the rest here, so
   * that a failed run's output is redacted whole before it is cut at the cap.
   */
  redactFailed?: string[];
  maxOutputBytes?: number;
  /**
   * Wrap the spawn in the platform network-isolation prefix (thesis §4.5.3
   * layer 4). Fail closed: an unavailable platform throws
   * NETWORK_ISOLATION_UNAVAILABLE before any process is spawned.
   */
  networkIsolation?: boolean;
  /**
   * Wrap the spawn in the platform filesystem-isolation prefix (thesis §4.5.3
   * layer 4). Fail closed: an unavailable platform throws
   * FS_ISOLATION_UNAVAILABLE before any process is spawned. Combines with
   * `networkIsolation` — the composer nests the two primaries or takes one
   * bwrap wrapper.
   */
  fsIsolation?: boolean;
  /**
   * The policy's `strict_tree_exit`: nothing the child
   * started outlives the call. win32 — the job wrapper in strict mode; a host
   * without the wrapper refuses the spawn (STRICT_TREE_EXIT_UNAVAILABLE)
   * before it starts. POSIX — the child's process group is killed after its
   * own exit (the timeout path already kills it): a descendant that called
   * `setsid`, or one running as another user (EPERM), escapes — as on the
   * timeout path.
   */
  strictTreeExit?: boolean;
  /** Written to the child's standard input, which is then ended; zeroed when the call settles. */
  stdin?: Buffer;
  /**
   * Its abort ends the child's tree as the timeout does; aborted before the spawn, no child
   * starts and the run settles as a failed spawn.
   */
  signal?: AbortSignal;
}

/**
 * Grace period after the child's own exit for its stdio streams to flush. A
 * grandchild that inherited stdout/stderr keeps them open, so `'close'` may
 * never arrive; past this the captured output is returned as-is.
 */
const STREAM_FLUSH_GRACE_MS = 1_000;

/**
 * Backstop after a timeout kill has been delivered: settle even if neither
 * exit nor close lands. Armed once `killTree` resolves, not at dispatch — a
 * backstop that raced the kill itself settled the spawn before the child's
 * exit under load, and with it skipped the descendant sweep. On win32 the
 * backstop starts the sweep itself before settling, so a late or
 * missing exit no longer means no sweep.
 */
const KILL_SETTLE_MS = 2_000;

/** Bound on waiting for the win32 taskkill helper to close before the backstop is armed. */
const KILL_HELPER_TIMEOUT_MS = 10_000;

/**
 * Terminate the child AND anything it spawned. Killing only the direct child
 * leaves a grandchild holding the inherited stdio — and, since the child is a
 * process-group leader (POSIX `detached`), the group signal is what reaches
 * the whole tree. On Windows the same job is done by the OS-shipped `taskkill
 * /T`, pinned to System32 and given nothing but a numeric pid.
 * Resolves once the kill has been delivered: on Windows when the taskkill
 * helper closes (bounded by KILL_HELPER_TIMEOUT_MS) — a helper that ran and
 * exited non-zero first falls back to a direct kill of the child, as a helper
 * that could not be started does (128, a process already gone, is a no-op
 * there) — and immediately on every other path.
 * On the job tier the kill is the direct kill of the wrapper — its job handle
 * closes and the kernel takes the tree — and no taskkill helper runs.
 */
function killTree(child: ChildProcess, treeKill: TreeKillMechanism | undefined): Promise<void> {
  const pid = child.pid;
  const killDirect = (): void => {
    try {
      child.kill("SIGKILL");
    } catch {
      // The child is already gone.
    }
  };
  if (pid === undefined) {
    killDirect();
    return Promise.resolve();
  }
  if (process.platform === "win32") {
    if (treeKill === "job") {
      // The wrapper holds the only handle to the job: terminating it closes
      // the handle and the kernel takes every job member with it.
      killDirect();
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      let killer: ChildProcess;
      try {
        const taskkill = system32Path("taskkill.exe");
        killer = spawn(taskkill, ["/pid", String(pid), "/T", "/F"], {
          shell: false,
          windowsHide: true,
          stdio: "ignore",
        });
      } catch {
        killDirect();
        resolve();
        return;
      }
      let done = false;
      const delivered = (): void => {
        if (done) return;
        done = true;
        clearTimeout(bound);
        resolve();
      };
      const bound = setTimeout(() => {
        killer.kill();
        delivered();
      }, KILL_HELPER_TIMEOUT_MS);
      if (bound.unref) bound.unref();
      killer.on("error", () => {
        killDirect();
        delivered();
      });
      killer.on("close", (code) => {
        if (code !== 0) killDirect();
        delivered();
      });
    });
  }
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    killDirect();
  }
  return Promise.resolve();
}

/**
 * Lets this process end though a descendant still holds a settled or ended child's streams. They
 * stay open and are read on: destroyed, they would fail that descendant's writes while a daemon
 * runs.
 */
export function unrefChild(child: ChildProcess): void {
  child.unref();
  // The declared stream types leave out that a piped stream is a socket, and its `unref`.
  for (const stream of [child.stdin, child.stdout, child.stderr] as (Socket | null)[]) {
    stream?.unref();
  }
}

/** Strips every non-empty string of `secrets`, with its common encodings, from captured output. */
export function redactCaptured(text: string, secrets: readonly string[] | undefined): string {
  return redactValues(text, secrets ?? []);
}

/**
 * Spawn a subprocess with no shell (`shell:false`), capture stdout/stderr into
 * capped buffers, enforce a timeout (SIGKILL on exceed) and redact injected
 * credential strings from the captured output. Shared by the process, Git,
 * SSH, SFTP and Docker contexts and, through `spawnDuplex`, the sftp render, so
 * the process-mediated capture discipline is defined once.
 *
 * The returned promise always settles: the timeout kills the child's whole
 * process group, settlement is driven by the child's own `'exit'` with a
 * bounded flush grace (not by `'close'`, which a surviving grandchild holding
 * the inherited stdio can withhold forever), and a post-kill backstop settles
 * even if the kill itself does not take. On win32 — where the kill is a
 * taskkill helper and a timed-out spawn is swept for descendants, from the
 * exit when it lands and from the backstop when it does not — the sweep
 * starts within KILL_HELPER_TIMEOUT_MS + KILL_SETTLE_MS (12 s) of the timeout
 * on either path and settlement follows within DESCENDANT_SWEEP_TIMEOUT_MS
 * (30 s) of its start: the worst case is timeout + 42 s. POSIX has no helper
 * and no sweep: timeout + KILL_SETTLE_MS — a pending SIGKILL is delivered
 * before a process returns to user mode, so a child that outlives the group
 * kill by KILL_SETTLE_MS is in an uninterruptible wait and never executes
 * again; the credential it holds is inert.
 * A pending promise here would strand the caller's `finally` — the plaintext
 * wipe, the ephemeral ssh-agent socket and the identity/known-hosts temp
 * files all hang off it.
 *
 * Isolation — network, filesystem or both — is applied here, at the single
 * spawn seam, after the caller's allowlist resolution, so no process-mediated
 * context can forget it: the vault-authored wrapper prefixes the argv, and the
 * resolved pinned command stays the audited payload. Composing the two
 * dimensions belongs to `requireIsolation`; the seam only reports which
 * mechanisms it got. unshare, setpriv and sandbox-exec exec the payload in
 * place; bwrap stays as a monitor that returns the payload's status and takes
 * it down when the monitor is killed (`--die-with-parent`), and the
 * process-group kill below reaches both — so pid (the kill target), kill and
 * exit-code semantics hold for every wrapper.
 */
export async function spawnCaptured(
  command: string,
  args: string[],
  opts: SpawnCapturedOptions,
): Promise<SpawnCapturedResult> {
  try {
    return await spawnUnwiped(command, args, opts);
  } finally {
    opts.stdin?.fill(0);
  }
}

/** A child spoken to through its standard input and output while it runs (`spawnDuplex`). */
export interface DuplexChild {
  /**
   * Hands the chunk to `stdin.write` and resolves in its callback, error or not; never
   * rejects. The chunk is zeroed in that callback, never before; where the input can no
   * longer take it (no child, input destroyed or ended, `settled` resolved) it is zeroed and
   * the call resolves at once. Await each write before the next: the callback is the
   * backpressure.
   */
  write(chunk: Buffer): Promise<void>;
  /** Ends the child's input; a no-op without a child or after `settled`. */
  end(): void;
  /**
   * The one consumer of the child's standard output: raw `Buffer`s, never decoded, never
   * capped, none after `settled`; until it is attached the stream stays paused while the
   * child runs, and a consumer attached after the child's exit receives nothing. A second
   * call throws; a consumer that throws ends the child as `abort` does.
   */
  onData(consumer: (chunk: Buffer) => void): void;
  /** Ends the child's tree as its timeout does, and reads as one; once only, never after `settled`. */
  abort(): void;
  /** `spawnCaptured`'s result with `stdout` empty; resolving zeroes every chunk still pending. */
  settled: Promise<SpawnCapturedResult>;
}

export type SpawnDuplexOptions = Omit<SpawnCapturedOptions, "stdin">;

/**
 * `spawnCaptured`'s second entry point, for a child spoken to in both directions (the sftp
 * render's `ssh -s`): the same spawn, isolation, job wrapper, tree kill, sweep and budget.
 * Rejects where `spawnCaptured` rejects, before anything spawns; a spawn that fails resolves
 * a `DuplexChild` whose `settled` carries `spawn_failed`. `stdin` gets one `error` listener
 * (`EPIPE`, on win32 `EOF`, when the child closes its input) and is destroyed at the settle;
 * standard error is captured, capped and redacted with `opts.redact` as in `spawnCaptured`,
 * and `settled.truncated` is that stream's alone. `settled` keeps `spawnCaptured`'s bound.
 */
export async function spawnDuplex(
  command: string,
  args: string[],
  opts: SpawnDuplexOptions,
): Promise<DuplexChild> {
  const prepared = await prepareSpawn(command, args, opts);
  let child: ChildProcess | undefined;
  let expire: (() => void) | undefined;
  let done = false;
  let consumed = false;
  let consumerFailed = false;
  const pending = new Set<{ chunk: Buffer; resolve: () => void }>();

  const supervised = superviseChild(prepared, opts, {
    wire: (spawned, expireChild) => {
      child = spawned;
      expire = expireChild;
      spawned.stdin?.on("error", () => {});
    },
  });
  const settled = supervised.then((result) => {
    done = true;
    for (const entry of pending) {
      entry.chunk.fill(0);
      entry.resolve();
    }
    pending.clear();
    child?.stdin?.destroy();
    return result;
  });

  return {
    write(chunk: Buffer): Promise<void> {
      const stdin = child?.stdin;
      if (done || !stdin || stdin.destroyed || stdin.writableEnded) {
        chunk.fill(0);
        return Promise.resolve();
      }
      return new Promise<void>((resolve) => {
        const entry = { chunk, resolve };
        pending.add(entry);
        stdin.write(chunk, () => {
          if (!pending.delete(entry)) return;
          chunk.fill(0);
          resolve();
        });
      });
    },
    end(): void {
      const stdin = child?.stdin;
      if (done || !stdin || stdin.destroyed || stdin.writableEnded) return;
      stdin.end();
    },
    onData(consumer: (chunk: Buffer) => void): void {
      if (consumed) throw new Error("spawnDuplex takes one consumer");
      consumed = true;
      child?.stdout?.on("data", (chunk: Buffer) => {
        if (done || consumerFailed) return;
        try {
          consumer(chunk);
        } catch {
          consumerFailed = true;
          expire?.();
        }
      });
    },
    abort(): void {
      expire?.();
    },
    settled,
  };
}

async function spawnUnwiped(
  command: string,
  args: string[],
  opts: SpawnCapturedOptions,
): Promise<SpawnCapturedResult> {
  const prepared = await prepareSpawn(command, args, opts);
  return superviseChild(prepared, opts, {
    wire: (child, _expire, stdout) => {
      if (opts.stdin !== undefined) {
        child.stdin?.on("error", () => {});
        child.stdin?.end(opts.stdin);
      }
      child.stdout?.on("data", (chunk: Buffer) => stdout.push(chunk));
    },
  });
}

interface PreparedSpawn {
  command: string;
  args: string[];
  isolationMechanism: NetworkIsolationMechanism | undefined;
  fsIsolationMechanism: FsIsolationMechanism | undefined;
  treeKill: TreeKillMechanism | undefined;
  strict: boolean;
}

async function prepareSpawn(
  command: string,
  args: string[],
  opts: SpawnCapturedOptions,
): Promise<PreparedSpawn> {
  let isolationMechanism: NetworkIsolationMechanism | undefined;
  let fsIsolationMechanism: FsIsolationMechanism | undefined;
  if (opts.networkIsolation === true || opts.fsIsolation === true) {
    const wrapped = await requireIsolation(command, args, {
      network: opts.networkIsolation === true,
      fs: opts.fsIsolation === true,
    });
    command = wrapped.command;
    args = wrapped.args;
    isolationMechanism = wrapped.networkMechanism;
    fsIsolationMechanism = wrapped.fsMechanism;
  }
  // Every win32 spawn runs inside the job wrapper when the host can build and
  // run it, in the mode the policy asks for; off win32
  // wrapInJob answers a miss without probing.
  const strict = opts.strictTreeExit === true;
  let treeKill: TreeKillMechanism | undefined;
  const job = await wrapInJob(command, args, strict ? "strict" : "keep");
  if (job.mechanism === "job") {
    command = job.command;
    args = job.args;
    treeKill = "job";
  } else if (process.platform === "win32") {
    // A strict secret never runs on the taskkill tier: the job is the only
    // mechanism that keeps the promise, so its absence refuses the use here —
    // env built, nothing spawned — exactly where isolation refuses.
    if (strict) throw VaultError.strictTreeExitUnavailable(job.reason);
    treeKill = "taskkill";
  }
  return { command, args, isolationMechanism, fsIsolationMechanism, treeKill, strict };
}

interface ChildWiring {
  /** `stdout` is the capture the result's standard output is read from; a wiring that pushes nothing returns none. */
  wire(child: ChildProcess, expire: () => void, stdout: CappedOutput): void;
}

function superviseChild(
  prepared: PreparedSpawn,
  opts: SpawnCapturedOptions,
  wiring: ChildWiring,
): Promise<SpawnCapturedResult> {
  const { command, args, isolationMechanism, fsIsolationMechanism, treeKill, strict } = prepared;
  const cap = opts.maxOutputBytes ?? MAX_PROCESS_OUTPUT_BYTES;
  const slack = redactionReach([...(opts.redact ?? []), ...(opts.redactFailed ?? [])]);
  const stdout = new CappedOutput(cap, slack);
  const stderr = new CappedOutput(cap, slack);

  return new Promise<SpawnCapturedResult>((resolvePromise) => {
    let child: ReturnType<typeof spawn>;
    const spawnedAtMs = Date.now();
    const notSpawned: SpawnCapturedResult = {
      exit_code: null,
      stdout: "",
      stderr: "",
      timed_out: false,
      truncated: false,
      signal: null,
      spawn_failed: true,
      redacted: false,
      isolation_mechanism: isolationMechanism,
      fs_isolation_mechanism: fsIsolationMechanism,
      ...(treeKill ? { tree_kill: treeKill } : {}),
      // The policy that was in force for this spawn, like the isolation
      // booleans on the rows — copied from the policy, not from what the
      // child did. Nothing started, so nothing survived.
      ...(strict ? { strict_tree_exit: true as const } : {}),
    };
    if (opts.signal?.aborted) {
      resolvePromise(notSpawned);
      return;
    }
    try {
      child = spawn(command, args, {
        shell: false,
        env: opts.env,
        cwd: opts.cwd,
        windowsHide: true,
        // POSIX: own process group, so the timeout can signal the whole tree.
        // Windows has no equivalent (detached opens a console there) and uses
        // taskkill /T instead.
        detached: process.platform !== "win32",
      });
    } catch {
      resolvePromise(notSpawned);
      return;
    }

    let timedOut = false;
    let exited = false;
    let settled = false;
    let flushTimer: NodeJS.Timeout | undefined;
    let backstopTimer: NodeJS.Timeout | undefined;
    let sweep: Promise<DescendantSweepResult> | undefined;
    const onAbort = (): void => expire();

    const settle = (result: SpawnCapturedResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (flushTimer) clearTimeout(flushTimer);
      if (backstopTimer) clearTimeout(backstopTimer);
      opts.signal?.removeEventListener("abort", onAbort);
      resolvePromise(result);
      // Behind the resolve, so that a throw of it cannot withhold the settlement.
      unrefChild(child);
    };

    // win32 only, after a timeout kill: taskkill /T's descendant snapshot is
    // taken once, so a grandchild created inside that gap outlives the tree
    // kill with the credential in its inherited env. Started once — from the
    // child's exit or, when that never lands, from the settle backstop; the
    // sweep is bounded and every settlement path waits for it (see finish).
    const startSweep = (exitedAtMs: number): void => {
      if (!timedOut || treeKill !== "taskkill" || child.pid === undefined || sweep) return;
      sweep = sweepDescendants(child.pid, { spawnedAtMs, exitedAtMs }).catch(
        (): DescendantSweepResult => ({ killed: 0, failed: true }),
      );
    };

    const finish = (code: number | null, signal: string | null, spawnFailed: boolean): void => {
      const emit = (descendantSweep?: DescendantSweepResult): void => {
        // The wrapper's own failure (its reserved code AND its marker) is a
        // spawn that never ran — what a Node-level ENOENT is today.
        const wrapperFailed =
          treeKill === "job" && !timedOut && isJobWrapperFailure(code, stderr.toString());
        // A timed-out child was killed by the vault, so it reports as killed on
        // every platform: Windows has no signals and surfaces the taskkill as
        // an ordinary non-zero exit, which would otherwise read as the payload
        // having chosen that status.
        const exitCode = timedOut || wrapperFailed ? null : code;
        const failed = spawnFailed || wrapperFailed;
        const values = [
          ...(opts.redact ?? []),
          ...(exitCode === 0 && !failed ? [] : (opts.redactFailed ?? [])),
        ];
        const out = stdout.redacted(values);
        const err = stderr.redacted(values);
        settle({
          exit_code: exitCode,
          stdout: out.text,
          stderr: err.text,
          timed_out: timedOut,
          truncated: stdout.truncated || stderr.truncated,
          signal: timedOut ? (signal ?? "SIGKILL") : signal,
          spawn_failed: failed,
          redacted: out.changed || err.changed,
          isolation_mechanism: isolationMechanism,
          fs_isolation_mechanism: fsIsolationMechanism,
          ...(treeKill ? { tree_kill: treeKill } : {}),
          ...(strict ? { strict_tree_exit: true as const } : {}),
          // A sweep the child's exit never confirmed is unconfirmed whatever it
          // found: the kill was delivered, but the vault did not see it take.
          ...(descendantSweep
            ? {
                descendant_sweep: {
                  killed: descendantSweep.killed,
                  failed: descendantSweep.failed || !exited,
                },
              }
            : {}),
        });
      };
      if (sweep) void sweep.then(emit, () => emit({ killed: 0, failed: true }));
      else emit();
    };

    const expire = (): void => {
      if (timedOut || settled) return;
      timedOut = true;
      // A kill that does not take (an unkillable state, a failed taskkill)
      // must not strand the caller: settle with what was captured — but only
      // once the kill has been delivered, so a slow taskkill cannot settle the
      // spawn ahead of the exit that starts the descendant sweep, and with the
      // sweep run from here when that exit never comes.
      void killTree(child, treeKill).then(() => {
        if (settled) return;
        backstopTimer = setTimeout(() => {
          startSweep(Date.now());
          finish(null, "SIGKILL", false);
        }, KILL_SETTLE_MS);
        if (backstopTimer.unref) backstopTimer.unref();
      });
    };
    const timer = setTimeout(expire, opts.timeoutMs);
    if (timer.unref) timer.unref();
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    wiring.wire(child, expire, stdout);

    child.stderr?.on("data", (chunk: Buffer) => stderr.push(chunk));

    child.on("error", () => {
      if (child.pid === undefined) finish(null, null, true);
    });

    // 'close' waits for every stdio stream to end — a grandchild that inherited
    // them can hold it back indefinitely, so the child's own 'exit' starts a
    // bounded flush window instead. On the normal path 'close' follows within
    // microseconds and settles immediately with the complete output.
    child.on("exit", (code, signal) => {
      exited = true;
      // POSIX strict tree exit: the child left on its own —
      // take the process group it led (`detached`) with it. The timeout path
      // killed the group already; ESRCH means nobody was left. A descendant
      // that called `setsid`, or one running as another user (EPERM), escapes
      // — as on the timeout path. On win32 the job did this in the kernel.
      if (strict && !timedOut && process.platform !== "win32" && child.pid !== undefined) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          // The group is empty, already gone — or EPERM: a member running as
          // another user, which the escape clause above names.
        }
      }
      if (settled) return;
      startSweep(Date.now());
      if (flushTimer) return;
      flushTimer = setTimeout(() => finish(code, signal ?? null, false), STREAM_FLUSH_GRACE_MS);
      if (flushTimer.unref) flushTimer.unref();
    });

    child.on("close", (code, signal) => {
      finish(code, signal ?? null, false);
    });
  });
}
