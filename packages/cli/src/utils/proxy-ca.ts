import { randomBytes } from "node:crypto";
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  openSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { ErrorCode, VaultError, errnoOf } from "@harpoc/shared";
import type { ProxyCaMaterial, ProxyClassicalCa } from "@harpoc/core";

/** The trust anchor's name in a consumer directory, beside `token.jwt`. */
export const CONSUMER_CA_FILE = "ca.pem";

/**
 * `<consumer>/ca.pem`'s mode: the token file's — the daemon writes, the consumer's group reads;
 * the set-group-ID consumer directory gives the group, and on win32 the file inherits the
 * directory's access list (no `icacls`, as `token.jwt`).
 */
export const CONSUMER_CA_FILE_MODE = 0o640;

/** `proxy ca export --out`'s mode: the root certificate is public, its reader any consumer. */
export const EXPORTED_CA_FILE_MODE = 0o644;

/**
 * win32: a rename over a file another handle holds open fails `EPERM` (the token writer's
 * measurement, `core/src/access/token-rotation.ts`) — retried this often, this far apart.
 */
const WIN32_RENAME_ATTEMPTS = 20;
const WIN32_RENAME_RETRY_MS = 25;
const WIN32_RENAME_RETRIED = new Set(["EPERM", "EBUSY", "EACCES"]);

/** The stored CA's `notAfter` as `VaultError.proxyCaExpired` states it (core's one `CERT_EXPIRED`). */
const EXPIRED_AT = / expired at ([^\s;]+);/;

/** The label of the one key a primary CA is post-quantum on, and a classical CA stands beside. */
const POST_QUANTUM_CA = "ML-DSA-65";

/** The classical CA as `server start --proxy-classical` uses it, for the agents it names. */
export interface ClassicalCaWiring {
  /** What `createEgressProxy` takes as `classical`: no `chain` tells it that this CA has expired. */
  options: {
    agents: string[];
    chain?: { certPem: string; keyPem: Buffer };
    keyAlgorithm: string;
  };
  /** Absent where the CA has expired: its agents' directories then get no root. */
  live?: { rootPem: string; fingerprint256: string };
}

/**
 * The Harpoc CA as `server start --proxy` uses it: `options` is what `createEgressProxy` takes
 * (the intermediate, its key's PEM bytes — zero-filled by the daemon once the proxy is created,
 * `wipeCaKeys` — and the host list that bounds CONNECT in both modes); the root is written into the
 * consumer directories; the rest names the CA in the startup line. `classical` only where an agent
 * is named classical.
 */
export interface ProxyCaWiring {
  options: { certPem: string; keyPem: Buffer; hosts: string[] };
  rootPem: string;
  keyAlgorithm: string;
  postQuantum: boolean;
  unconstrained: boolean;
  notAfter: number;
  fingerprint256: string;
  classical?: ClassicalCaWiring;
}

/** The agents the daemon's options name: classical ones, and those with a `--proxy-pass-connect` spec. */
export interface ProxyCaAgents {
  classicalAgents: readonly string[];
  passConnectAgents: readonly string[];
}

function classicalWiring(
  classical: ProxyClassicalCa,
  agents: readonly string[],
): ClassicalCaWiring | undefined {
  if (classical.state === "none") return undefined;
  const { keyAlgorithm } = classical;
  if (classical.state === "expired") return { options: { agents: [...agents], keyAlgorithm } };
  const { certPem, keyPem, rootPem, fingerprint256 } = classical;
  return {
    options: { agents: [...agents], chain: { certPem, keyPem }, keyAlgorithm },
    live: { rootPem, fingerprint256 },
  };
}

/**
 * Each agent named classical by what it is served while that CA is expired: the 501, or its own
 * `--proxy-pass-connect` spec, under which a CONNECT is a blind tunnel or `403` and never the 501.
 */
function expiredClassicalLine(
  notAfter: number,
  { classicalAgents, passConnectAgents }: ProxyCaAgents,
): string {
  const own = classicalAgents.filter((agent) => passConnectAgents.includes(agent));
  const refused = classicalAgents.filter((agent) => !passConnectAgents.includes(agent));
  const until = "until harpoc proxy ca init --classical --force";
  const served = `for ${own.join(", ")} the blind tunnels of --proxy-pass-connect stay served and every other host is refused`;
  const state =
    refused.length === 0
      ? `${served} ${until}`
      : `CONNECT to its hosts answers 501 to ${refused.join(", ")} ${until}${own.length === 0 ? "" : `; ${served}`}`;
  return `[harpoc] classical Harpoc CA expired at ${new Date(notAfter).toISOString()} — ${state}`;
}

function wiringOf(material: ProxyCaMaterial, agents: ProxyCaAgents): ProxyCaWiring {
  const named = agents.classicalAgents.length > 0;
  const postQuantum = material.keyAlgorithm === POST_QUANTUM_CA;
  if (named && !postQuantum) {
    throw VaultError.proxyClassicalCaNotConfigured("primary-not-post-quantum");
  }
  const classical =
    named && material.classical !== undefined
      ? classicalWiring(material.classical, agents.classicalAgents)
      : undefined;
  if (named && classical === undefined) {
    throw VaultError.proxyClassicalCaNotConfigured("no-classical");
  }
  if (material.keyAlgorithm === "EC P-256") {
    console.error(
      `[harpoc] Harpoc CA uses EC P-256 — harpoc proxy ca init --force replaces it with ${POST_QUANTUM_CA}`,
    );
  }
  if (material.classical?.state === "expired") {
    console.error(expiredClassicalLine(material.classical.notAfter, agents));
  }
  return {
    options: { certPem: material.certPem, keyPem: material.keyPem, hosts: material.hosts },
    rootPem: material.rootPem,
    keyAlgorithm: material.keyAlgorithm,
    postQuantum,
    unconstrained: material.unconstrained,
    notAfter: material.notAfter,
    fingerprint256: material.fingerprint256,
    ...(classical === undefined ? {} : { classical }),
  };
}

/**
 * The engine's one load, shaped for the daemon; undefined when the vault holds no CA, and when
 * it holds an expired one: the line on stderr, the daemon started intercepting no host — a CONNECT
 * then answers 501, or beside a `--proxy-pass-connect` spec is a blind tunnel where the caller's
 * spec admits it and no secret is brokered for it, else `403 PROXY_CONNECT_DENIED`. The classical
 * CA is asked for, and its key read, only where an agent is named: one that is not served refuses
 * `CERT_NOT_CONFIGURED`, and an expired one is a line, no host intercepted for its agents. Every
 * way out behind the load but the wiring itself zero-fills the keys the load handed over.
 */
export async function loadProxyCaWiring(
  engine: { loadProxyCa(options?: { classical?: boolean }): Promise<ProxyCaMaterial | null> },
  agents: ProxyCaAgents,
): Promise<ProxyCaWiring | undefined> {
  const named = agents.classicalAgents.length > 0;
  let material: ProxyCaMaterial | null;
  try {
    material = await engine.loadProxyCa({ classical: named });
  } catch (err) {
    if (!(err instanceof VaultError) || err.code !== ErrorCode.CERT_EXPIRED) throw err;
    const expiredAt = EXPIRED_AT.exec(err.message)?.[1] ?? "<unknown>";
    const served =
      agents.passConnectAgents.length > 0
        ? "; blind tunnels stay served, a brokered host is refused"
        : "";
    console.error(
      `[harpoc] Harpoc CA expired at ${expiredAt} — no host is intercepted until harpoc proxy ca init --force${served}`,
    );
    return undefined;
  }
  if (material === null) {
    if (named) throw VaultError.proxyClassicalCaNotConfigured("no-primary");
    return undefined;
  }
  try {
    return wiringOf(material, agents);
  } catch (err) {
    material.keyPem.fill(0);
    if (material.classical?.state === "live") material.classical.keyPem.fill(0);
    throw err;
  }
}

/** Zero-fills the key bytes of every CA loaded; the proxy keeps none of them once it is created. */
export function wipeCaKeys(ca: ProxyCaWiring | undefined): void {
  ca?.options.keyPem.fill(0);
  ca?.classical?.options.chain?.keyPem.fill(0);
}

/**
 * The root each consumer directory gets: that of the chain its agent, the directory's name, is
 * served. None for a classical agent whose CA has expired: the primary's root would vouch for a
 * chain that agent is never served.
 */
export function consumerCaFiles(
  ca: ProxyCaWiring,
  consumers: readonly { consumer: string; dir: string }[],
): { dir: string; rootPem: string }[] {
  return consumers.flatMap(({ consumer, dir }) => {
    const { classical } = ca;
    const rootPem =
      classical?.options.agents.includes(consumer) === true ? classical.live?.rootPem : ca.rootPem;
    return rootPem === undefined ? [] : [{ dir, rootPem }];
  });
}

function directories(count: number): string {
  return `${String(count)} consumer director${count === 1 ? "y" : "ies"}`;
}

/**
 * The start's line on the `ca.pem` files: `files` as `consumerCaFiles` gives them for `consumers`
 * directories. None where each directory is an agent's whose classical CA has expired, since the
 * directories are there and nothing is written.
 */
export function caFilesLine(
  ca: ProxyCaWiring,
  consumers: number,
  files: readonly { rootPem: string }[],
): string | undefined {
  const { classical } = ca;
  const live = classical?.live;
  if (consumers === 0) {
    const classicalExport =
      classical === undefined || live === undefined
        ? ""
        : `, harpoc proxy ca export --classical the classical one, for ${classical.options.agents.join(", ")}`;
    return `[harpoc] Harpoc CA: no consumer directory, no ca.pem written (harpoc proxy ca export prints the certificate${classicalExport})`;
  }
  if (files.length === 0) return undefined;
  const ofClassical = files.filter(({ rootPem }) => rootPem === live?.rootPem).length;
  const second = live === undefined ? "" : ` and the classical one to ${directories(ofClassical)}`;
  return `[harpoc] Harpoc CA: the certificate written to ${directories(files.length - ofClassical)}${second} (<consumer>/ca.pem)`;
}

/** The first eight octets of a SHA-256 fingerprint — the startup line's short form. */
export function fingerprintPrefix(fingerprint256: string): string {
  return `${fingerprint256.split(":").slice(0, 8).join(":")}…`;
}

/**
 * The startup line's CONNECT clause: ` — CONNECT for <n> host(s)` (the form integration's
 * CONNECT rows match), then the CA's algorithm and short fingerprint — the fallback says its
 * certificates are unconstrained and when they expire — and a live classical CA's with its agents.
 */
export function connectSummary(ca: ProxyCaWiring): string {
  const unconstrained = ca.unconstrained ? ", certificates unconstrained" : "";
  const until = ca.unconstrained ? `, until ${new Date(ca.notAfter).toISOString()}` : "";
  const live = ca.classical?.live;
  const classical =
    ca.classical === undefined || live === undefined
      ? ""
      : `; classical ${ca.classical.options.keyAlgorithm}, SHA-256 ${fingerprintPrefix(live.fingerprint256)}, for ${ca.classical.options.agents.join(", ")}`;
  return ` — CONNECT for ${String(ca.options.hosts.length)} host(s)${unconstrained} (Harpoc CA ${ca.keyAlgorithm}, SHA-256 ${fingerprintPrefix(ca.fingerprint256)}${until}${classical})`;
}

/** A synchronous pause between win32 rename attempts. */
function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function renameOver(tmp: string, path: string): void {
  for (let attempt = 1; ; attempt += 1) {
    try {
      renameSync(tmp, path);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (
        process.platform !== "win32" ||
        attempt >= WIN32_RENAME_ATTEMPTS ||
        code === undefined ||
        !WIN32_RENAME_RETRIED.has(code)
      ) {
        throw err;
      }
      sleepSync(WIN32_RENAME_RETRY_MS);
    }
  }
}

function caFileError(path: string, err: unknown): VaultError {
  return new VaultError(
    ErrorCode.FILE_IO_ERROR,
    `could not write the CA certificate ${path} (${errnoOf(err) ?? "unknown error"})`,
  );
}

/**
 * Replace `path` with the PEM through a temporary `<file>.<12 hex>.tmp` beside it — `wx` at
 * `mode`, on POSIX `fchmod(mode)` before any byte (the umask may have narrowed the open),
 * `fsync`ed and `rename`d over the file — so a reader sees the old certificate or the new one,
 * whole. The token writer's shape (`core/src/access/token-rotation.ts`). A failure removes the
 * temporary and throws `FILE_IO_ERROR` naming the path and the errno code.
 */
export function writeCaFile(path: string, pem: string, mode: number): void {
  const tmp = join(dirname(path), `${basename(path)}.${randomBytes(6).toString("hex")}.tmp`);
  let fd: number;
  try {
    fd = openSync(tmp, "wx", mode);
  } catch (err) {
    throw caFileError(path, err);
  }
  let open = true;
  try {
    if (process.platform !== "win32") fchmodSync(fd, mode);
    const bytes = Buffer.from(pem, "utf8");
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(fd, bytes, offset, bytes.length - offset);
    fsyncSync(fd);
    open = false;
    closeSync(fd);
    renameOver(tmp, path);
  } catch (err) {
    if (open) {
      try {
        closeSync(fd);
      } catch {
        // The thrown error names the file.
      }
    }
    try {
      unlinkSync(tmp);
    } catch {
      // Best effort: the thrown error names the file.
    }
    throw caFileError(path, err);
  }
}

/**
 * Each root as `<dir>/ca.pem`, in order, at `CONSUMER_CA_FILE_MODE` — the first failure throws,
 * before any listener's `server.start` row (fail closed). Returns the paths written.
 */
export function writeConsumerCaFiles(files: readonly { dir: string; rootPem: string }[]): string[] {
  return files.map(({ dir, rootPem }) => {
    const path = join(dir, CONSUMER_CA_FILE);
    writeCaFile(path, rootPem, CONSUMER_CA_FILE_MODE);
    return path;
  });
}
