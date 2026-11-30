import { existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname } from "node:path";
import ssh2 from "ssh2";
import type { Server as SshServer } from "ssh2";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { resolveExecutable } from "./allowlist.js";
import { tierRequired } from "./__fixtures__/platform-tier.js";
import { generateEd25519HostKeys } from "./__fixtures__/ssh2-host-keys.js";
import { KEY_A } from "./__fixtures__/ssh-public-keys.js";
import { spawnCaptured } from "./spawn-captured.js";
import type { SpawnCapturedResult } from "./spawn-captured.js";
import {
  baseSshEnv,
  isHostKeyFailure,
  sshHardeningArgs,
  writeIdentityFile,
  writeKnownHosts,
} from "./ssh-common.js";
import type { KnownHostsFiles, TempSshFile } from "./ssh-common.js";
import { system32Path } from "../win32-paths.js";

const { Server } = ssh2;

const BS = String.fromCharCode(92);
const SSH =
  process.platform === "win32" ? resolveExecutable(system32Path("OpenSSH", "ssh.exe"), []) : null;

it.runIf(process.platform === "win32")(
  "ssh-live tier: required legs fail instead of skipping when the native ssh client is unresolvable",
  () => {
    if (SSH === null && tierRequired("ssh-live")) {
      throw new Error(
        'HARPOC_REQUIRE_PLATFORM_TESTS demands the "ssh-live" tier but no native ssh client resolves',
      );
    }
  },
);

/** `path`, a drive path, spelled through its drive's administrative share: `\\localhost\C$\…`. */
function administrativeShare(path: string): string {
  return `${BS}${BS}localhost${BS}${path.slice(0, 1)}$${path.slice(2)}`;
}

function overrideTempEnv(dir: string): { TMPDIR?: string; TMP?: string; TEMP?: string } {
  const saved = { TMPDIR: process.env.TMPDIR, TMP: process.env.TMP, TEMP: process.env.TEMP };
  process.env.TMPDIR = dir;
  process.env.TMP = dir;
  process.env.TEMP = dir;
  return saved;
}

function restoreTempEnv(saved: { TMPDIR?: string; TMP?: string; TEMP?: string }): void {
  if (saved.TMPDIR === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = saved.TMPDIR;
  if (saved.TMP === undefined) delete process.env.TMP;
  else process.env.TMP = saved.TMP;
  if (saved.TEMP === undefined) delete process.env.TEMP;
  else process.env.TEMP = saved.TEMP;
}

/** The known-hosts pair and the identity file, written with the temporary directory on `dir`. */
function writeUnder(
  dir: string,
  pin: string,
): { knownHosts: KnownHostsFiles; identity: TempSshFile } {
  const saved = overrideTempEnv(dir);
  try {
    const knownHosts = writeKnownHosts([pin]);
    try {
      return { knownHosts, identity: writeIdentityFile(KEY_A) };
    } catch (err) {
      knownHosts.dispose();
      throw err;
    }
  } finally {
    restoreTempEnv(saved);
  }
}

describe.runIf(process.platform === "win32" && SSH !== null)(
  "a known-hosts file on the administrative share pins its host",
  () => {
    let server: SshServer | undefined;
    let port = 0;
    let hostLine = "";
    const offered: string[] = [];

    beforeAll(async () => {
      const hostKeys = generateEd25519HostKeys();
      hostLine = hostKeys.public.split(/\s+/).slice(0, 2).join(" ");
      const srv = new Server({ hostKeys: [hostKeys.private] }, (client) => {
        client
          .on("authentication", (ctx) => {
            if (ctx.method === "publickey") {
              offered.push(`${ctx.key.algo} ${ctx.key.data.toString("base64")}`);
            }
            ctx.reject(["publickey"]);
          })
          .on("error", () => undefined);
      });
      server = srv;
      await new Promise<void>((resolve) => {
        srv.listen(0, "127.0.0.1", () => {
          port = (srv.address() as { port: number }).port;
          resolve();
        });
      });
    });

    afterAll(() => {
      server?.close();
    });

    it("the client ends at the authentication, not at the host key", async (ctx) => {
      const share = administrativeShare(tmpdir());
      try {
        readdirSync(share);
      } catch {
        return ctx.skip("the administrative share cannot be read");
      }
      const { knownHosts, identity } = writeUnder(share, `[127.0.0.1]:${String(port)} ${hostLine}`);
      let seen: SpawnCapturedResult;
      try {
        seen = await spawnCaptured(
          SSH as string,
          [
            ...sshHardeningArgs(knownHosts, identity.file, 10),
            "-p",
            String(port),
            "-l",
            "u",
            "--",
            "127.0.0.1",
            "true",
          ],
          { env: baseSshEnv([]), timeoutMs: 15_000 },
        );
      } finally {
        knownHosts.dispose();
        identity.dispose();
      }

      expect(knownHosts.file.startsWith(share)).toBe(true);
      expect(identity.file.startsWith(share)).toBe(true);
      expect(
        [dirname(knownHosts.file), dirname(identity.file)].filter((dir) => existsSync(dir)),
      ).toEqual([]);
      expect(isHostKeyFailure(seen.stderr), seen.stderr).toBe(false);
      expect(seen.stderr, seen.stderr).toMatch(/Permission denied/);
      expect(seen.exit_code).toBe(255);
      expect(offered).toEqual([KEY_A]);
    }, 60_000);
  },
);
