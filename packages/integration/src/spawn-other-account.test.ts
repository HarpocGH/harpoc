import { randomInt } from "node:crypto";
import { controlledPathDirs, resolveExecutable, spawnCaptured } from "@harpoc/core";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { assertTierAvailable } from "./helpers/platform-tiers.js";
import { runAs, runCommand, sudoArgv } from "./helpers/spawn-cli.js";

/**
 * The limit `docs/reference/isolation-spawn.md` states for what an acknowledged
 * `sudo` runs under another account, on a real kernel: the vault's account is
 * the suite's own, the other HARPOC_TWO_UID_AGENT_USER. In process, since only
 * the suite's account may `sudo`.
 *
 * Linux only, tier `two-uid`. Without `use_pty`, `pam_session` and
 * `pam_setcred` classic sudo runs the command in its own place: the use then
 * settles by the backstop alone, so the first row refuses such a host instead of
 * passing for another reason.
 */

const AGENT_USER = process.env["HARPOC_TWO_UID_AGENT_USER"];
const TIMEOUT_MS = 5_000;
/** The seam's bound past the deadline off win32 (`isolation-spawn.md`). */
const SETTLE_BOUND_MS = 2_000;
const LOAD_SLACK_MS = 10_000;
const SETTLE_LIMIT_MS = TIMEOUT_MS + SETTLE_BOUND_MS + LOAD_SLACK_MS;

describe.skipIf(process.platform !== "linux")(
  "what sudo runs under another account (Linux only: sudo -n -u)",
  () => {
    let available = false;
    let sudo = "";
    let version = "";
    let agent = "";
    let agentUid = "";
    let seconds = "";
    let command = "";

    /** Uids, not names: ps cuts a long account name. */
    async function uidsOf(commandLine: string): Promise<string[]> {
      const listed = await runCommand("ps", ["-ww", "-eo", "euid=,args="]);
      expect(listed.code, listed.stderr).toBe(0);
      return listed.stdout
        .split("\n")
        .filter((line) => line.endsWith(commandLine))
        .map((line) => line.replace(/^\s*(\d+)\s.*$/, "$1"))
        .sort();
    }

    async function settledInTime<T>(run: Promise<T>, startedAt: number): Promise<T> {
      let timer: NodeJS.Timeout | undefined;
      const late = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => {
            reject(
              new Error(`the spawn had not settled ${String(SETTLE_LIMIT_MS)} ms after its start`),
            );
          },
          startedAt + SETTLE_LIMIT_MS - performance.now(),
        );
      });
      try {
        return await Promise.race([run, late]);
      } finally {
        clearTimeout(timer);
      }
    }

    function endedAsAgent(): ReturnType<typeof runAs> {
      return runAs(agent, ["pkill", "-KILL", "-u", agent, "-f", `${command}$`]);
    }

    beforeAll(async () => {
      let probeError: unknown;
      try {
        if (AGENT_USER === undefined) throw new Error("HARPOC_TWO_UID_AGENT_USER is not set");
        const resolved = resolveExecutable("sudo", controlledPathDirs());
        if (resolved === null) throw new Error("no sudo resolves");
        const id = await runCommand(resolved, sudoArgv(AGENT_USER, ["id", "-u"]));
        if (id.code !== 0) {
          throw new Error(`sudo -n -u ${AGENT_USER} cannot run id: ${id.stderr.trim()}`);
        }
        sudo = resolved;
        agent = AGENT_USER;
        agentUid = id.stdout.trim();
        available = true;
      } catch (err) {
        probeError = err;
      }
      assertTierAvailable("two-uid", available, probeError);
      if (!available) return;
      const named = await runCommand(sudo, ["--version"]);
      expect(named.code, named.stderr).toBe(0);
      version = named.stdout.replace(/\n[^]*$/, "");
    });

    beforeEach(() => {
      seconds = String(randomInt(3_600, 36_000));
      command = `sleep ${seconds}`;
    });

    it("a timeout ends sudo and settles the use within its bound, and the command runs on", async (ctx) => {
      if (!available) return ctx.skip();
      let ended: Awaited<ReturnType<typeof runAs>>;
      const startedAt = performance.now();
      const run = spawnCaptured(sudo, sudoArgv(agent, ["sleep", seconds]), {
        timeoutMs: TIMEOUT_MS,
        env: {},
      });
      try {
        await vi.waitFor(
          async () => {
            expect(
              await uidsOf(command),
              `${version}: before the deadline sudo should run as root beside the command. The other account alone is a sudo that ran the command in its own place (sudoers: use_pty, pam_session and pam_setcred all off), a second root a monitor in front of the command (use_pty, I/O logging)`,
            ).toEqual(["0", agentUid].sort());
          },
          { timeout: TIMEOUT_MS, interval: 50 },
        );
        expect(await settledInTime(run, startedAt)).toMatchObject({
          exit_code: null,
          timed_out: true,
          spawn_failed: false,
          signal: "SIGKILL",
        });
        expect(
          await uidsOf(command),
          `${version}: after the timeout the command alone should be left. A root beside it is a sudo the vault's account could not kill, nothing left a command that ended with its sudo`,
        ).toEqual([agentUid]);
      } finally {
        ended = await endedAsAgent();
      }
      expect(ended.code, ended.stderr).toBe(0);
    }, 60_000);

    it("strict_tree_exit kills what the child leaves behind at its normal exit, and not what sudo started under the other account", async (ctx) => {
      if (!available) return ctx.skip();
      const leaveOne = ["-c", `${command} >/dev/null 2>&1 </dev/null & echo $!`];
      async function strictRun(program: string, args: string[]): Promise<string> {
        const startedAt = performance.now();
        const run = spawnCaptured(program, args, {
          timeoutMs: TIMEOUT_MS + LOAD_SLACK_MS,
          env: {},
          strictTreeExit: true,
        });
        const result = await settledInTime(run, startedAt);
        expect(result).toMatchObject({ exit_code: 0, timed_out: false, strict_tree_exit: true });
        expect(result.stdout).toMatch(/^\d+\n$/);
        return result.stdout.trim();
      }

      const ownUid = String(process.getuid?.());
      let ended: Awaited<ReturnType<typeof runAs>>;
      try {
        const own = await strictRun("/bin/sh", leaveOne);
        await vi.waitFor(
          async () => {
            const listed = await runCommand("ps", ["-o", "euid=", "-p", own]);
            expect(listed.stdout.trim(), "the control: the account's own process is killed").toBe(
              "",
            );
          },
          { timeout: TIMEOUT_MS, interval: 50 },
        );

        await strictRun(sudo, sudoArgv(agent, ["sh", ...leaveOne]));
        await vi.waitFor(
          async () => {
            expect(
              await uidsOf(command),
              `${version}: after the strict kill the other account's process should run on`,
            ).toEqual([agentUid]);
          },
          { timeout: TIMEOUT_MS, interval: 50 },
        );
      } finally {
        await runCommand("pkill", ["-KILL", "-u", ownUid, "-f", `${command}$`]);
        ended = await endedAsAgent();
      }
      expect(ended.code, ended.stderr).toBe(0);
    }, 60_000);
  },
);
