import { execFile } from "node:child_process";
import { VaultError } from "@harpoc/shared";
import type { SshClientUse } from "@harpoc/shared";
import { COMPOSITE_KEY_TYPE } from "./ssh-agent/composite-key.js";
import type { SshPqKex } from "./ssh-common.js";
import { baseSshEnv, SSH_PQ_KEX } from "./ssh-common.js";

export interface SshVersion {
  major: number;
  minor: number;
}

export const SSH_PASSWORD_LOGIN_MIN_VERSION = [8, 4] as const;

const SSH_READ_TIMEOUT_MS = 10_000;

/** The numbers of an OpenSSH or Win32-OpenSSH `ssh -V` line; `null` for any other text. */
export function parseSshVersion(stderr: string): SshVersion | null {
  const match = /^OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)/.exec(stderr);
  if (match === null) return null;
  return { major: Number(match[1]), minor: Number(match[2]) };
}

/** Whether `version` is at or above `floor`, judged on major, then minor. */
export function sshVersionAtLeast(version: SshVersion, floor: readonly [number, number]): boolean {
  const [major, minor] = floor;
  if (version.major !== major) return version.major > major;
  return version.minor >= minor;
}

export function formatSshVersion(version: SshVersion): string {
  return `${String(version.major)}.${String(version.minor)}`;
}

/** Both streams of `sshPath` run with `args` under `env`, without a shell; `null` on any failure, a non-zero exit and an output over `maxBytes` included. */
function askSsh(
  sshPath: string,
  args: readonly string[],
  env: Record<string, string>,
  timeoutMs: number,
  maxBytes: number,
): Promise<{ stdout: string; stderr: string } | null> {
  return new Promise((resolve) => {
    try {
      execFile(
        sshPath,
        args,
        {
          env,
          shell: false,
          timeout: timeoutMs,
          windowsHide: true,
          maxBuffer: maxBytes,
          encoding: "utf8",
        },
        (err, stdout, stderr) => resolve(err === null ? { stdout, stderr } : null),
      );
    } catch {
      resolve(null);
    }
  });
}

/**
 * The version of the ssh client at `sshPath`, read from the standard error of `ssh -V` under
 * `env`, without a shell, within `timeoutMs` and 4 KiB of output; `null` on any failure, a
 * non-zero exit included.
 */
export async function readSshVersion(
  sshPath: string,
  env: Record<string, string>,
  timeoutMs = SSH_READ_TIMEOUT_MS,
): Promise<SshVersion | null> {
  const answer = await askSsh(sshPath, ["-V"], env, timeoutMs, 4096);
  return answer === null ? null : parseSshVersion(answer.stderr);
}

/**
 * The names the ssh client at `sshPath` lists for `ssh -Q <list>` under `env`, one a line of its
 * standard output, without a shell, within `timeoutMs` and 16 KiB of output; `null` on any
 * failure, a non-zero exit included.
 */
export async function readSshList(
  sshPath: string,
  list: "kex" | "key",
  env: Record<string, string>,
  timeoutMs = SSH_READ_TIMEOUT_MS,
): Promise<ReadonlySet<string> | null> {
  const answer = await askSsh(sshPath, ["-Q", list], env, timeoutMs, 16_384);
  return answer === null ? null : new Set(answer.stdout.split(/\r?\n/).filter(Boolean));
}

/**
 * Refuse, `SSH_CLIENT_UNSUPPORTED` with the texts of `use`, an ssh client below
 * `SSH_PASSWORD_LOGIN_MIN_VERSION` or whose version cannot be read: a client that is no OpenSSH
 * has neither `SSH_ASKPASS_REQUIRE` nor the options the render passes.
 */
export async function refuseUnsupportedSshClient(
  sshPath: string,
  envAllowlist: readonly string[],
  use: SshClientUse = "bootstrap",
): Promise<void> {
  const version = await readSshVersion(sshPath, baseSshEnv(envAllowlist));
  const floor = SSH_PASSWORD_LOGIN_MIN_VERSION.join(".");
  if (version === null) throw VaultError.sshClientBelowFloor(null, floor, use);
  if (!sshVersionAtLeast(version, SSH_PASSWORD_LOGIN_MIN_VERSION)) {
    throw VaultError.sshClientBelowFloor(formatSshVersion(version), floor, use);
  }
}

/**
 * The names of `SSH_PQ_KEX` that the ssh client's own list holds, in that order. Refused,
 * `PQ_KEY_EXCHANGE_REQUIRED` for the client, is one whose list holds none or cannot be read.
 */
export async function refuseClientWithoutPqKex(
  sshPath: string,
  envAllowlist: readonly string[],
): Promise<readonly SshPqKex[]> {
  const listed = await readSshList(sshPath, "kex", baseSshEnv(envAllowlist));
  const counted = SSH_PQ_KEX.filter((name) => listed?.has(name) === true);
  if (counted.length === 0) throw VaultError.pqKeyExchangeRequired("ssh-client");
  return counted;
}

/** What an ssh client's own `ssh -Q key` says of the hybrid type; `unread` for a list that cannot be read or is empty. */
export type HybridListing = "listed" | "lacking" | "unread";

/** The reading of the client at `sshPath`, `unread` for `null`, no client. */
export async function readHybridListing(
  sshPath: string | null,
  envAllowlist: readonly string[],
): Promise<HybridListing> {
  if (sshPath === null) return "unread";
  const types = await readSshList(sshPath, "key", baseSshEnv(envAllowlist));
  if (!types?.size) return "unread";
  return types.has(COMPOSITE_KEY_TYPE) ? "listed" : "lacking";
}

/**
 * Refuse, `SSH_CLIENT_UNSUPPORTED`, an ssh client whose own list does not hold the hybrid type,
 * where the use's own key (`keyType`, `null` for one not read yet) is of it or where the pins the
 * use can meet are hybrid keys alone (`hybridPins`): such a client passes over them, and the use
 * would end as at a wrong host. A list that cannot be read is refused, in words of its own, for a
 * hybrid key alone: it says nothing against the pins, which ssh judges. For any other key and other
 * pins nothing is asked, nor is a client whose reading the caller has, `listing`.
 */
export async function refuseClientWithoutKeyType(
  sshPath: string | null,
  envAllowlist: readonly string[],
  keyType: string | null,
  hybridPins: boolean,
  listing?: HybridListing,
): Promise<void> {
  const hybridKey = keyType === COMPOSITE_KEY_TYPE;
  if (!hybridKey && !hybridPins) return;
  const read = listing ?? (await readHybridListing(sshPath, envAllowlist));
  if (read === "lacking") throw VaultError.sshClientLacksKeyType("read");
  if (read === "unread" && hybridKey) throw VaultError.sshClientLacksKeyType("unread");
}
