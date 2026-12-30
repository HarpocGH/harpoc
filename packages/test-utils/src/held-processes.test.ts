import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isAlive, leashedHold } from "./held-processes.js";

/** Beyond a row's own limit: a child that ends within one was ended by its leash. */
const HOLD_MS = 60_000;
/** Four looks at the directory. */
const LOOKS_MS = 1_000;
const GONE = { timeout: 10_000, interval: 50 };

describe("isAlive", () => {
  it.each([
    ["ESRCH", false],
    ["EPERM", true],
    ["EINVAL", true],
  ])("a process whose signal 0 fails %s: alive is %s", (code, alive) => {
    const kill = vi.spyOn(process, "kill").mockImplementation(() => {
      throw Object.assign(new Error(code), { code });
    });
    try {
      expect(isAlive(4_242)).toBe(alive);
      expect(kill.mock.calls).toEqual([[4_242, 0]]);
    } finally {
      kill.mockRestore();
    }
  });
});

describe("leashedHold — a child that a cleanup ends without a signal", () => {
  let dir: string;
  let child: ChildProcess | undefined;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-leash-"));
  });

  afterEach(async () => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    if (child !== undefined && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill("SIGKILL");
      await exited;
    }
    child = undefined;
  });

  async function held(holdMs: number): Promise<ChildProcess> {
    const started = spawn(
      process.execPath,
      ["-e", `process.stdout.write("up"); ${leashedHold(dir, holdMs)}`],
      { stdio: ["ignore", "pipe", "ignore"], windowsHide: true },
    );
    child = started;
    await once(started.stdout, "data");
    return started;
  }

  it("stands while its row's directory stands, and ends once the directory is gone", async () => {
    const one = await held(HOLD_MS);
    await new Promise((resolve) => setTimeout(resolve, LOOKS_MS));
    expect(one.exitCode).toBeNull();

    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

    await vi.waitFor(() => expect(one.exitCode).toBe(0), GONE);
  }, 30_000);

  it("ends at its own time while the directory stands", async () => {
    const startedAt = Date.now();
    const one = await held(LOOKS_MS);

    await vi.waitFor(() => expect(one.exitCode).toBe(0), GONE);

    expect(Date.now() - startedAt).toBeGreaterThanOrEqual(LOOKS_MS);
    expect(existsSync(dir)).toBe(true);
  }, 30_000);
});
