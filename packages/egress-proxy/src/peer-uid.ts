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

/** `TCP_ESTABLISHED` (1) in the `st` column, which the kernel prints as two hex digits. */
const ESTABLISHED = "01";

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

interface SocketLine {
  uid: number;
  inode: number;
}

interface Waiter {
  pair: TcpPair;
  found: SocketLine | undefined;
  ambiguous: boolean;
  unestablished: boolean;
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

/** Whether `later` lists the socket of `first` again: the kernel prints inode 0 for every socket no process holds, so two such lines are not shown to be one. */
function sameSocket(first: SocketLine, later: SocketLine): boolean {
  return later.inode !== 0 && later.uid === first.uid && later.inode === first.inode;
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
 * `/proc/net/tcp` and `/proc/net/tcp6` in the IPv4-mapped spelling, both read for
 * every lookup and their lines counted together: that of exactly one socket over
 * both, in the established state (`st` `01`), with an inode, of a connection that
 * neither ended nor closed while it was read. Beside connections that open and
 * close the kernel can list a socket twice in one read and leave one out of it: a
 * line with the uid and the inode of an earlier one counts once, any other second
 * line and any line in another state name nobody, and a lookup no line was found
 * for is scanned once more, never a third time. Reads run one at a time, each for
 * every socket waiting when it starts, both scans under one `timeoutMs`; a scan
 * that fails or outlasts it rejects every lookup not yet answered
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
      const [, local, remote, state] = line.trim().split(/\s+/, 4);
      for (const waiter of byColumns.get(`${local} ${remote}`) ?? []) {
        const found = clientSocketLine(line, waiter.pair, order, mapped);
        if (found === undefined) continue;
        if (state !== ESTABLISHED) waiter.unestablished = true;
        if (waiter.found === undefined) waiter.found = found;
        else if (!sameSocket(waiter.found, found)) waiter.ambiguous = true;
      }
    }
  }

  async function scan(batch: readonly Waiter[], signal: AbortSignal): Promise<void> {
    await readTable(TCP_TABLE, batch, false, signal);
    try {
      await readTable(TCP6_TABLE, batch, true, signal);
    } catch (err) {
      // A kernel booted with ipv6.disable=1 has no tcp6 table: no line there.
      if (errnoOf(err) !== "ENOENT") throw err;
    }
  }

  function settle(waiter: Waiter, completed: boolean): void {
    waiter.release();
    if (!completed) {
      waiter.reject(VaultError.proxyPeerLookupFailed());
      return;
    }
    const { ended, ambiguous, unestablished, found } = waiter;
    const named =
      !ended && !ambiguous && !unestablished && found !== undefined && found.inode !== 0;
    waiter.resolve(named ? found.uid : undefined);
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
    const scanned = (waiters: readonly Waiter[]): Promise<boolean> =>
      Promise.race([scan(waiters, controller.signal), late]).then(
        () => true,
        () => false,
      );
    try {
      const first = await scanned(batch);
      const unnamed: Waiter[] = [];
      for (const waiter of batch) {
        if (first && waiter.found === undefined && !waiter.ended) unnamed.push(waiter);
        else settle(waiter, first);
      }
      if (unnamed.length === 0) return;
      const second = await scanned(unnamed);
      for (const waiter of unnamed) settle(waiter, second);
    } finally {
      clearTimeout(timer);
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
        found: undefined,
        ambiguous: false,
        unestablished: false,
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
