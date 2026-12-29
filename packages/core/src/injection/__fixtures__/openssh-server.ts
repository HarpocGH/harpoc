import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";

export interface OpensshKeyPair {
  private: string;
  public: string; // "<type> <base64>", no comment
}

export interface OpensshServerOptions {
  hostKeys: readonly string[]; // private keys in OpenSSH's own container
  authorizedKey: string; // "<type> <base64>"; publickey is the one method
  kex?: string; // `KexAlgorithms`, the release's default list without it
  host?: string; // listen address, default "127.0.0.1"
}

export interface OpensshServer {
  host: string;
  port: number;
  user: string;
  /** Ends the listener, waits until every session has ended, and answers all that they logged. */
  close(): Promise<string>;
}

/** One connection of a server's log at `DEBUG1`. */
export interface LoggedConnection {
  client: string | undefined; // the version the client sent
  exchange: string | undefined;
  hostKey: string | undefined;
  login: string | undefined; // the short type and the fingerprint of the key that logged in
}

const START_ATTEMPTS = 5;
export const OPENSSH_SERVER_DEADLINE_MS = 15_000;

const removeDir = (dir: string): void =>
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

/** The prefix of the pinned OpenSSH build that `HARPOC_OPENSSH_PQ_DIR` names, or null where no such build stands there. */
export function opensshPqDir(): string | null {
  const dir = process.env["HARPOC_OPENSSH_PQ_DIR"];
  if (dir === undefined || dir === "") return null;
  const needed = ["sbin/sshd", "bin/ssh", "bin/sftp", "bin/ssh-keygen"];
  return needed.every((file) => existsSync(join(dir, file))) ? dir : null;
}

function prefix(): string {
  const dir = opensshPqDir();
  if (dir === null) throw new Error("HARPOC_OPENSSH_PQ_DIR names no OpenSSH build");
  return dir;
}

/** The version the pinned client sends a server: its own `ssh -V` without the portable release's suffix. */
export function pinnedClientVersion(): string {
  const { stderr } = spawnSync(join(prefix(), "bin", "ssh"), ["-V"], {
    encoding: "utf8",
    timeout: OPENSSH_SERVER_DEADLINE_MS,
  });
  const version = /^(OpenSSH_\d+\.\d+)p\d+,/.exec(stderr)?.[1];
  if (version === undefined) throw new Error("the pinned ssh -V names no portable OpenSSH");
  return version;
}

export function opensshKeyPair(type: "ed25519" | "ssh-mldsa44-ed25519"): OpensshKeyPair {
  const dir = mkdtempSync(join(tmpdir(), "harpoc-osk-"));
  try {
    const file = join(dir, "key");
    execFileSync(
      join(prefix(), "bin", "ssh-keygen"),
      ["-q", "-t", type, "-N", "", "-C", "", "-f", file],
      { stdio: ["ignore", "ignore", "pipe"], timeout: OPENSSH_SERVER_DEADLINE_MS },
    );
    const line = readFileSync(`${file}.pub`, "utf8").trim().split(/\s+/).slice(0, 2).join(" ");
    return { private: readFileSync(file, "utf8"), public: line };
  } finally {
    removeDir(dir);
  }
}

function freePort(host: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, host, () => {
      const { port } = probe.address() as AddressInfo;
      probe.close(() => resolve(port));
    });
  });
}

/**
 * `sshd -D -e` of the pinned build under the suite's own account, at `LogLevel DEBUG1`, where its
 * log names each connection's exchange and keys. The configuration, the host keys and
 * `authorized_keys` stand in a temporary directory that `close` removes; `StrictModes` is off, as
 * sshd refuses a key file under a directory anyone can write, `/tmp`. A session has the suite's own
 * `PATH`: sshd's default does not hold the git of the dev container.
 */
export async function startOpensshServer(options: OpensshServerOptions): Promise<OpensshServer> {
  const sshd = join(prefix(), "sbin", "sshd");
  const host = options.host ?? "127.0.0.1";
  const dir = mkdtempSync(join(tmpdir(), "harpoc-osd-"));
  const hostKeyFiles = options.hostKeys.map((key, i) => {
    const file = join(dir, `host_key_${String(i)}`);
    writeFileSync(file, key, { mode: 0o600 });
    return file;
  });
  writeFileSync(join(dir, "authorized_keys"), `${options.authorizedKey}\n`, { mode: 0o600 });

  // sshd takes no port 0, so another process can have the port by the time it binds.
  const started = async (attempt: number): Promise<OpensshServer> => {
    const port = await freePort(host);
    const config = join(dir, "sshd_config");
    writeFileSync(
      config,
      [
        `ListenAddress ${host}`,
        `Port ${String(port)}`,
        ...hostKeyFiles.map((file) => `HostKey ${file}`),
        `AuthorizedKeysFile ${join(dir, "authorized_keys")}`,
        "AuthenticationMethods publickey",
        "StrictModes no",
        "PidFile none",
        "Subsystem sftp internal-sftp",
        `SetEnv "PATH=${process.env["PATH"] ?? ""}"`,
        "LogLevel DEBUG1",
        ...(options.kex === undefined ? [] : [`KexAlgorithms ${options.kex}`]),
        "",
      ].join("\n"),
      { mode: 0o600 },
    );
    const child = spawn(sshd, ["-D", "-e", "-f", config], { stdio: ["ignore", "ignore", "pipe"] });
    let log = "";
    const ended = new Promise<void>((resolve) => child.once("close", () => resolve()));
    let late = false;
    const deadline = setTimeout(() => {
      late = true;
      child.kill("SIGKILL");
    }, OPENSSH_SERVER_DEADLINE_MS);
    const listening = await new Promise<boolean>((resolve, reject) => {
      child.once("error", reject);
      child.stderr.on("data", (chunk: Buffer) => {
        log += chunk.toString("utf8");
        if (log.includes(`Server listening on ${host} port ${String(port)}.`)) resolve(true);
      });
      void ended.then(() => resolve(false));
    }).finally(() => clearTimeout(deadline));
    if (!listening) {
      if (late) {
        throw new Error(
          `sshd did not listen within ${String(OPENSSH_SERVER_DEADLINE_MS)} ms:\n${log}`,
        );
      }
      if (attempt < START_ATTEMPTS && /^Bind to port \d+ on \S+ failed: /m.test(log)) {
        return started(attempt + 1);
      }
      throw new Error(`sshd ended before it listened:\n${log}`);
    }
    let closing: Promise<string> | undefined;
    const close = async (): Promise<string> => {
      let outlived = false;
      child.kill();
      const deadline = setTimeout(() => {
        outlived = true;
        child.kill("SIGKILL");
        // A session holds the stream open, and the child's `close` waits for the stream.
        child.stderr.destroy();
      }, OPENSSH_SERVER_DEADLINE_MS);
      await ended;
      clearTimeout(deadline);
      removeDir(dir);
      if (outlived) {
        throw new Error(
          `a session outlived sshd by ${String(OPENSSH_SERVER_DEADLINE_MS)} ms:\n${log}`,
        );
      }
      return log;
    };
    return { host, port, user: userInfo().username, close: () => (closing ??= close()) };
  };

  try {
    return await started(1);
  } catch (err) {
    removeDir(dir);
    throw err;
  }
}

/** Every connection of a server's log, in order, one that sent no version among them. */
export function loggedConnections(log: string): LoggedConnection[] {
  return log
    .split(/^(?=Connection from )/m)
    .slice(1)
    .map((connection) => {
      const found = (pattern: RegExp): string | undefined => pattern.exec(connection)?.[1];
      return {
        client: found(/remote software version (\S+)/),
        exchange: found(/^debug1: kex: algorithm: (.+?)(?: \[preauth\])?\r?$/m),
        hostKey: found(/^debug1: kex: host key algorithm: (.+?)(?: \[preauth\])?\r?$/m),
        login: found(/^Accepted publickey for \S+ from \S+ port \d+ ssh2: (\S+ SHA256:\S+)/m),
      };
    });
}
