import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BOOTSTRAP_REMOTE_COMMAND } from "../ssh-injector-bootstrap-script.js";
import { makeBootstrapStandIns, runBootstrapScript, standInCommand } from "./bootstrap-standins.js";
import { untilGone } from "./spawn-children.js";
import { overrideTempEnv, restoreTempEnv } from "./temp-env.js";

const DIR = "/tmp/harpoc-bootstrap-Ab1_.-";
const TEXTS = [
  "PATH=/usr/sbin:/usr/bin:/sbin:/bin;",
  "D=/etc/sudoers.d;",
  "visudo -c -f /etc/sudoers ||",
] as const;

function count(text: string, part: string): number {
  return text.split(part).length - 1;
}

describe("standInCommand", () => {
  it("the three texts are replaced", () => {
    const command = standInCommand(BOOTSTRAP_REMOTE_COMMAND, DIR);
    expect(count(command, `PATH=${DIR}/bin:/usr/sbin:/usr/bin:/sbin:/bin;`)).toBe(2);
    expect(count(command, `D=${DIR}/sudoers.d;`)).toBe(1);
    expect(count(command, `visudo -c -f ${DIR}/sudoers ||`)).toBe(1);
    expect(command.includes("/etc/")).toBe(false);
    expect(
      command
        .split(`PATH=${DIR}/bin:`)
        .join("PATH=")
        .split(`D=${DIR}/sudoers.d;`)
        .join("D=/etc/sudoers.d;")
        .split(`-f ${DIR}/sudoers ||`)
        .join("-f /etc/sudoers ||"),
    ).toBe(BOOTSTRAP_REMOTE_COMMAND);
  });

  it.each(TEXTS)("a text that is missing or doubled is refused: %s", (text) => {
    expect(() => standInCommand(BOOTSTRAP_REMOTE_COMMAND.replace(text, ""), DIR)).toThrow(
      /occurs \d+ times/,
    );
    expect(() => standInCommand(BOOTSTRAP_REMOTE_COMMAND.replace(text, text + text), DIR)).toThrow(
      /occurs \d+ times/,
    );
  });

  it("a command that still names /etc/ is refused", () => {
    expect(() => standInCommand(`${BOOTSTRAP_REMOTE_COMMAND} /etc/passwd`, DIR)).toThrow(
      "still names /etc/",
    );
  });

  it.each(["/tmp/harpoc bootstrap", "/tmp/harpoc$bootstrap"])(
    "a directory with a blank or a $ is refused: %j",
    (dir) => {
      expect(() => standInCommand(BOOTSTRAP_REMOTE_COMMAND, dir)).toThrow("outside A-Z a-z 0-9");
    },
  );
});

describe("makeBootstrapStandIns", () => {
  it("a refused `TMPDIR` leaves no directory under `tmpdir()`", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-standins-")));
    const refused = join(root, "a b");
    mkdirSync(refused);
    const saved = overrideTempEnv(refused);
    try {
      expect(() => makeBootstrapStandIns()).toThrow("outside A-Z a-z 0-9");
      expect(readdirSync(tmpdir())).toEqual([]);
    } finally {
      restoreTempEnv(saved);
      rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });
});

describe("runBootstrapScript", () => {
  it.skipIf(process.platform === "win32")(
    "a stand-in whose script starts a grandchild that sleeps is gone, grandchild included, after the deadline (skipped on win32, which has no /bin/sh)",
    async () => {
      const home = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-standins-")));
      try {
        const shPid = join(home, "sh.pid");
        const grandchildPid = join(home, "grandchild.pid");
        await expect(
          runBootstrapScript(
            '/bin/sleep 60 & echo $! >"$HOME/grandchild.pid"; echo $$ >"$HOME/sh.pid"; wait',
            home,
            Buffer.alloc(0),
            undefined,
            { deadlineMs: 2_000 },
          ),
        ).rejects.toThrow("the bootstrap script ran past 2000 ms");
        for (const file of [shPid, grandchildPid]) {
          expect(await untilGone(Number(readFileSync(file, "utf8")), 5_000)).toBe(true);
        }
      } finally {
        rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
    30_000,
  );
});
