import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OPENSSH_SERVER_DEADLINE_MS, startOpensshServer } from "./openssh-server.js";
import { isAlive, leashedHold } from "./spawn-children.js";

const OPTIONS = { hostKeys: [], authorizedKey: "ssh-ed25519 AAAA" };

// Skipped on win32: the stand-in for sshd is a shell script, and no win32 host has the pinned build.
describe.skipIf(process.platform === "win32")("startOpensshServer's two deadlines", () => {
  let dir: string;
  let temporary: string;
  /** The shell words of a process that stands in for sshd or a session until the row's directory is gone. */
  let hold: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-osf-"));
    temporary = join(dir, "tmp");
    for (const name of ["tmp", "bin", "sbin"]) mkdirSync(join(dir, name));
    for (const name of ["ssh", "sftp", "ssh-keygen"]) writeFileSync(join(dir, "bin", name), "");
    vi.stubEnv("HARPOC_OPENSSH_PQ_DIR", dir);
    vi.stubEnv("TMPDIR", temporary);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    hold = `"${process.execPath}" -e '${leashedHold(dir, 60_000)}'`;
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  function standIn(...lines: string[]): void {
    writeFileSync(join(dir, "sbin", "sshd"), ["#!/bin/sh", ...lines, ""].join("\n"), {
      mode: 0o755,
    });
  }

  /** The process id that the stand-in left in the file `name`. */
  function pidIn(name: string): Promise<number> {
    return vi.waitFor(
      () => {
        const text = readFileSync(join(dir, name), "utf8");
        if (!text.endsWith("\n")) throw new Error(`${name} is not written yet`);
        return Number(text);
      },
      { timeout: 10_000 },
    );
  }

  it("a server that never listens: refused once the killed child has closed, nothing of it left", async () => {
    standIn(`echo $$ >"${dir}/server"`, "echo never >&2", `exec ${hold}`);
    let pid = 0;
    const refused = startOpensshServer(OPTIONS).then(
      () => null,
      (err: Error) => ({ message: err.message, alive: isAlive(pid) }),
    );
    pid = await pidIn("server");
    vi.advanceTimersByTime(OPENSSH_SERVER_DEADLINE_MS);

    expect(await refused).toEqual({
      message: `sshd did not listen within ${String(OPENSSH_SERVER_DEADLINE_MS)} ms:\nnever\n`,
      alive: false,
    });
    expect(readdirSync(temporary)).toEqual([]);
  });

  it("a session that outlives the server: close is refused once the server has closed, its directory removed", async () => {
    standIn(
      `${hold} & echo $! >"${dir}/session"`,
      `echo $$ >"${dir}/server"`,
      `echo "Server listening on 127.0.0.1 port $(sed -n 's/^Port //p' "$4")." >&2`,
      `exec ${hold}`,
    );
    const server = await startOpensshServer(OPTIONS);
    const pid = await pidIn("server");
    await pidIn("session");
    const refused = server.close().then(
      () => null,
      (err: Error) => ({ message: err.message.split("\n")[0], alive: isAlive(pid) }),
    );
    vi.advanceTimersByTime(OPENSSH_SERVER_DEADLINE_MS);

    expect(await refused).toEqual({
      message: `a session outlived sshd by ${String(OPENSSH_SERVER_DEADLINE_MS)} ms:`,
      alive: false,
    });
    expect(readdirSync(temporary)).toEqual([]);
  });
});
