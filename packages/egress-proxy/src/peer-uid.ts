import { createReadStream } from "node:fs";
import { isIPv4, type Socket } from "node:net";
import { endianness } from "node:os";
import {
  PROXY_PEER_LOOKUP_TIMEOUT_MS,
  VaultError,
  errnoOf,
  isDecimalInteger,
} from "@harpoc/shared";

const TCP_TABLE = "/proc/net/tcp";
const TCP6_TABLE = "/proc/net/tcp6";

/** The first three words of `::ffff:0:0/96` as the kernel prints them, each in host byte order. */
const IPV4_MAPPED_PREFIX = {
  LE: "0000000000000000FFFF0000",
  BE: "00000000000000000000FFFF",
} as const;

/** An accepted connection's two ends, the listener's as local. */
export interface TcpPair {
  remoteAddress: string;
  remotePort: number;
  localAddress: string;
  localPort: number;
}

export type PeerUidLookup = (socket: Socket) => Promise<number | undefined>;

interface Waiter {
  pair: TcpPair;
  matches: number;
  found: { uid: number; inode: number } | undefined;
  ended: boolean;
  release: () => void;
  resolve: (uid: number | undefined) => void;
  reject: (err: VaultError) => void;
}

function addressColumn(
  address: string,
  port: number,
  order: "LE" | "BE",
  mapped: boolean,
): string | undefined {
  if (!isIPv4(address) || !Number.isInteger(port) || port < 0 || port > 65_535) return undefined;
  const octets = address.split(".").map((octet) => hex(Number(octet), 2));
  const word = (order === "LE" ? octets.reverse() : octets).join("");
  return `${mapped ? IPV4_MAPPED_PREFIX[order] : ""}${word}:${hex(port, 4)}`;
}

function hex(value: number, digits: number): string {
  return value.toString(16).toUpperCase().padStart(digits, "0");
}

/** The local and remote columns of `pair`'s client socket: its local end is the connection's remote one. */
function clientColumns(pair: TcpPair, order: "LE" | "BE", mapped: boolean): string | undefined {
  const local = addressColumn(pair.remoteAddress, pair.remotePort, order, mapped);
  const remote = addressColumn(pair.localAddress, pair.localPort, order, mapped);
  return local === undefined || remote === undefined ? undefined : `${local} ${remote}`;
}

/** The uid and inode of the line that is `pair`'s client socket, or undefined; `mapped` reads the tcp6 spelling. */
export function clientSocketLine(
  line: string,
  pair: TcpPair,
  order: "LE" | "BE",
  mapped: boolean,
): { uid: number; inode: number } | undefined {
  const [, local, remote, , , , , uid, , inode] = line.trim().split(/\s+/);
  if (uid === undefined || inode === undefined) return undefined;
  if (!isDecimalInteger(uid) || !isDecimalInteger(inode)) return undefined;
  if (`${local} ${remote}` !== clientColumns(pair, order, mapped)) return undefined;
  return { uid: Number(uid), inode: Number(inode) };
}

async function* fileLines(path: string, signal: AbortSignal): AsyncIterable<string> {
  let rest = "";
  for await (const chunk of createReadStream(path, { encoding: "latin1", signal })) {
    const parts = `${rest}${chunk as string}`.split("\n");
    rest = parts.pop() ?? "";
    yield* parts;
  }
  if (rest !== "") yield rest;
}

function ipv4Loopback(address: string | undefined): address is string {
  return address !== undefined && isIPv4(address) && address.startsWith("127.");
}

function loopbackPair(socket: Socket): TcpPair | undefined {
  const { remoteAddress, remotePort, localAddress, localPort } = socket;
  if (!ipv4Loopback(remoteAddress) || !ipv4Loopback(localAddress)) return undefined;
  if (remotePort === undefined || localPort === undefined) return undefined;
  return { remoteAddress, remotePort, localAddress, localPort };
}

/**
 * The uid that owns the client end of an accepted IPv4 loopback connection, from
 * `/proc/net/tcp`, else `/proc/net/tcp6` in the IPv4-mapped spelling: exactly one
 * line over both, with an inode, of a connection that neither ended nor closed
 * while it was read. Reads run one at a time, each for every socket waiting when
 * it starts; one that fails or outlasts `timeoutMs` rejects them all
 * `PROXY_PEER_LOOKUP_FAILED`.
 */
export function createPeerUidLookup(
  options: {
    lines?: (path: string, signal: AbortSignal) => AsyncIterable<string>;
    timeoutMs?: number;
    platform?: NodeJS.Platform;
    order?: "LE" | "BE";
  } = {},
): PeerUidLookup {
  const lines = options.lines ?? fileLines;
  const timeoutMs = options.timeoutMs ?? PROXY_PEER_LOOKUP_TIMEOUT_MS;
  const platform = options.platform ?? process.platform;
  const order = options.order ?? endianness();
  let waiting: Waiter[] = [];
  let reading = false;

  async function readTable(
    path: string,
    batch: readonly Waiter[],
    mapped: boolean,
    signal: AbortSignal,
  ): Promise<void> {
    const byColumns = new Map<string, Waiter[]>();
    for (const waiter of batch) {
      const columns = clientColumns(waiter.pair, order, mapped);
      if (columns === undefined) continue;
      byColumns.set(columns, [...(byColumns.get(columns) ?? []), waiter]);
    }
    for await (const line of lines(path, signal)) {
      const [, local, remote] = line.trim().split(/\s+/, 3);
      for (const waiter of byColumns.get(`${local} ${remote}`) ?? []) {
        const found = clientSocketLine(line, waiter.pair, order, mapped);
        if (found === undefined) continue;
        waiter.matches++;
        waiter.found = found;
      }
    }
  }

  async function scan(batch: readonly Waiter[], signal: AbortSignal): Promise<void> {
    await readTable(TCP_TABLE, batch, false, signal);
    const unlisted = batch.filter((waiter) => waiter.matches === 0);
    if (unlisted.length === 0) return;
    try {
      await readTable(TCP6_TABLE, unlisted, true, signal);
    } catch (err) {
      // A kernel booted with ipv6.disable=1 has no tcp6 table: no line there.
      if (errnoOf(err) !== "ENOENT") throw err;
    }
  }

  async function read(batch: readonly Waiter[]): Promise<void> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(VaultError.proxyPeerLookupFailed());
      }, timeoutMs);
    });
    let failed = false;
    try {
      await Promise.race([scan(batch, controller.signal), late]);
    } catch {
      failed = true;
    } finally {
      clearTimeout(timer);
    }
    for (const waiter of batch) {
      waiter.release();
      if (failed) {
        waiter.reject(VaultError.proxyPeerLookupFailed());
        continue;
      }
      const { ended, matches, found } = waiter;
      const named = !ended && matches === 1 && found !== undefined && found.inode !== 0;
      waiter.resolve(named ? found.uid : undefined);
    }
  }

  function drain(): void {
    if (reading || waiting.length === 0) return;
    reading = true;
    const batch = waiting;
    waiting = [];
    void read(batch).finally(() => {
      reading = false;
      drain();
    });
  }

  return (socket) => {
    if (platform !== "linux") return Promise.resolve(undefined);
    const pair = loopbackPair(socket);
    if (pair === undefined || socket.destroyed || socket.readableEnded) {
      return Promise.resolve(undefined);
    }
    return new Promise((resolve, reject) => {
      const waiter: Waiter = {
        pair,
        matches: 0,
        found: undefined,
        ended: false,
        release: () => undefined,
        resolve,
        reject,
      };
      const end = (): void => {
        waiter.ended = true;
      };
      socket.once("end", end);
      socket.once("close", end);
      waiter.release = () => {
        socket.off("end", end);
        socket.off("close", end);
      };
      waiting.push(waiter);
      queueMicrotask(drain);
    });
  };
}
