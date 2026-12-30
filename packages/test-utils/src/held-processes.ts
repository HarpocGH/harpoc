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

export async function untilGone(pid: number, deadlineMs = 10_000): Promise<boolean> {
  const deadline = Date.now() + deadlineMs;
  while (isAlive(pid)) {
    if (Date.now() >= deadline) return false;
    await new Promise<void>((resolve) => setTimeout(resolve, 250));
  }
  return true;
}

const LEASH_LOOK_MS = 250;

/**
 * The script of a process that a row leaves standing: it ends after `holdMs`, or once `dir`, the
 * row's directory, is gone. So a cleanup removes the directory and signals no id: an id whose
 * process has ended can be another's.
 */
export function leashedHold(dir: string, holdMs: number): string {
  return `setTimeout(() => {}, ${String(holdMs)}); setInterval(() => { if (!require("node:fs").existsSync(${JSON.stringify(dir)})) process.exit(0); }, ${String(LEASH_LOOK_MS)}).unref();`;
}
