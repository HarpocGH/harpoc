import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import type { SftpResult } from "@harpoc/shared";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { makeApiKey, secretUseRows } from "../__fixtures__/engine-seams.js";
import { VaultEngine } from "../vault-engine.js";
import { readSshFixture } from "./__fixtures__/agent-client.js";
import { withProcessEnv } from "./__fixtures__/git-suite.js";
import { nativeSsh, resolveNativeSshClient } from "./__fixtures__/native-ssh-client.js";
import { tierRequired } from "./__fixtures__/platform-tier.js";
import type { SftpServer } from "./__fixtures__/ssh2-sftp-server.js";
import { startSftpSshServer } from "./__fixtures__/ssh2-sftp-server.js";
import { requireFsIsolation } from "./fs-isolation.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const WIN32 = process.platform === "win32";
const SSH = nativeSsh();
const SFTP = resolveNativeSshClient("sftp");
const KEY = "ed25519_openssh";
const USER = "deploy";
const ROW_TIMEOUT_MS = 60_000;

it("ssh-live tier: required legs fail instead of skipping when ssh or sftp is unresolvable", () => {
  if ((SSH === null || SFTP === null) && tierRequired("ssh-live")) {
    throw new Error(
      'HARPOC_REQUIRE_PLATFORM_TESTS demands the "ssh-live" tier but no ssh or no sftp client resolves',
    );
  }
});

/**
 * The leg's own clients under the names `sftp` and `ssh` in `dir`. Off win32 each is a script that
 * ends in the real one, and `ssh` first tells on standard error that it was started: the real sftp
 * starts the ssh compiled into it unless it is handed another. On win32 both are copies.
 */
function placeClients(dir: string, sftp: string, ssh: string): void {
  if (WIN32) {
    const from = dirname(sftp);
    const needed = readdirSync(from).filter((name) => /\.dll$/i.test(name));
    for (const name of ["sftp.exe", "ssh.exe", ...needed]) {
      copyFileSync(join(from, name), join(dir, name));
    }
    return;
  }
  const script = (name: string, ...lines: string[]): void =>
    writeFileSync(join(dir, name), ["#!/bin/sh", ...lines, ""].join("\n"), { mode: 0o755 });
  script("sftp", `exec '${sftp}' "$@"`);
  script("ssh", `printf 'started %s\\n' "$0" >&2`, `exec '${ssh}' "$@"`);
}

describe.skipIf(SSH === null || SFTP === null)(
  "an sftp transfer by the leg's OpenSSH clients, in a directory whose name holds blanks",
  () => {
    let isolated = false;
    let root: string;
    let clients: string;
    let remote: string;
    let engine: VaultEngine;
    let server: SftpServer;

    beforeAll(async () => {
      if (WIN32) return;
      try {
        await requireFsIsolation("/bin/true", []);
        isolated = true;
      } catch (err) {
        if (tierRequired("fs-isolation")) throw err;
      }
    });

    beforeEach(async () => {
      root = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-sftp-live-")));
      clients = join(root, "a dir with blanks");
      remote = join(root, "remote");
      for (const dir of [clients, remote, join(root, "vault")]) mkdirSync(dir);
      placeClients(clients, SFTP as string, SSH as string);
      server = await startSftpSshServer({
        user: USER,
        authorizedKey: readSshFixture(`${KEY}.pub`).split(/\s+/).slice(0, 2).join(" "),
        root: remote,
      });
      engine = new VaultEngine({
        dbPath: join(root, "vault", "vault.db"),
        sessionPath: join(root, "vault", "session.json"),
      });
      await engine.initVault("password");
    });

    afterEach(async () => {
      await server.close();
      await engine.destroy();
      rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    // On win32 the ssh in its own directory is the one that sftp starts without being handed one
    // too (9.5p2, measured): there the row holds that the path is taken with its blanks. Windows
    // has no filesystem isolation.
    it.for([false, true])(
      "fs_isolation %s: served, through the ssh beside the allowlisted sftp",
      { timeout: ROW_TIMEOUT_MS },
      async (fsIsolation, ctx) => {
        if (fsIsolation && !isolated) return ctx.skip("filesystem isolation unavailable");
        const id = await makeApiKey(engine, "k", readSshFixture(KEY));
        const content = randomBytes(64);
        const local = join(root, "local.bin");
        writeFileSync(local, content);
        await engine.setInjectionPolicy("secret://k", {
          command_allowlist: [join(clients, WIN32 ? "sftp.exe" : "sftp")],
          host_allowlist: ["127.0.0.1"],
          local_dirs: [root],
          fs_isolation: fsIsolation,
        });
        await engine.setConnectionConfig("secret://k", {
          ssh: { known_hosts: [`[127.0.0.1]:${String(server.port)} ${server.hostKeyLine}`] },
        });

        const path = [clients, process.env.PATH ?? ""].join(delimiter);
        const result = (await withProcessEnv({ PATH: path }, () =>
          engine.useSecret("secret://k", {
            type: "sftp",
            host: "127.0.0.1",
            port: server.port,
            user: USER,
            operation: "upload",
            local_path: local,
            remote_path: "/report.bin",
          }),
        )) as SftpResult;

        expect(result.exit_code).toBe(0);
        expect(readFileSync(join(remote, "report.bin")).equals(content)).toBe(true);
        expect(server.seen.connections).toBe(1);
        expect(result.stderr.split("\n").filter((line) => line.startsWith("started "))).toEqual(
          WIN32 ? [] : [`started ${join(clients, "ssh")}`],
        );
        const rows = secretUseRows(engine, id);
        expect(rows).toHaveLength(1);
        expect(rows[0]).toMatchObject({
          success: true,
          detail: {
            context: "sftp",
            fs_isolation: fsIsolation,
            ...(fsIsolation ? { fs_isolation_mechanism: expect.any(String) as unknown } : {}),
          },
        });
      },
    );
  },
);
