import { EventEmitter } from "node:events";
import type { Socket } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, PROXY_PEER_LOOKUP_TIMEOUT_MS } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { createPeerUidLookup } from "./peer-uid.js";

const TCP = "/proc/net/tcp";
const TCP6 = "/proc/net/tcp6";
const HEADER =
  "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const HEADER6 =
  "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const FOREIGN = "EACCES: permission denied, open '/proc/net/tcp'";

/** A line as `get_tcp4_sock` writes one: sl, the local and remote columns, st, …, uid, timeout, inode, …. */
function line(
  local: string,
  remote: string,
  uid: number | string,
  inode: number | string,
  state = "01",
): string {
  return `   7: ${local} ${remote} ${state} 00000000:00000000 00:00000000 00000000 ${String(uid).padStart(5)}        0 ${String(inode)} 1 0000000000000000 20 4 30 10 -1`;
}

/** 127.0.0.1:3128 accepted from 127.0.0.1:46498 (B5A2), :46499 (B5A3) and :46500 (B5A4). */
const LISTENER = line("0100007F:0C38", "00000000:0000", 1000, 101, "0A");
const SERVER_END = line("0100007F:0C38", "0100007F:B5A2", 1000, 102);
const CLIENT_END = line("0100007F:B5A2", "0100007F:0C38", 1001, 103);
const CLIENT_B5A3 = line("0100007F:B5A3", "0100007F:0C38", 1002, 104);
const CLIENT_B5A4 = line("0100007F:B5A4", "0100007F:0C38", 1003, 105);

type Lines = (path: string, signal: AbortSignal) => AsyncIterable<string>;

async function* iterate(lines: readonly string[], gate?: Promise<void>): AsyncIterable<string> {
  await gate;
  yield* lines;
}

async function* endless(): AsyncIterable<string> {
  yield HEADER;
  await new Promise<never>(() => undefined);
}

function tables(byPath: Record<string, readonly string[]>, gate?: Promise<void>) {
  const reads: string[] = [];
  let started = (): void => undefined;
  const reading = new Promise<void>((resolve) => {
    started = resolve;
  });
  const lines: Lines = (path) => {
    reads.push(path);
    started();
    return iterate(byPath[path] ?? [], gate);
  };
  return { reads, reading, lines };
}

function lookupOver(
  byPath: Record<string, readonly string[]>,
  opts: { order?: "LE" | "BE"; gate?: Promise<void> } = {},
) {
  const table = tables(byPath, opts.gate);
  const lookup = createPeerUidLookup({
    lines: table.lines,
    platform: "linux",
    order: opts.order ?? "LE",
  });
  return { ...table, lookup };
}

function gate(): { gate: Promise<void>; open: () => void } {
  let open = (): void => undefined;
  const gated = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { gate: gated, open };
}

function tracked<T>(promise: Promise<T>): { promise: Promise<T>; settled: () => boolean } {
  let settled = false;
  promise.then(
    () => (settled = true),
    () => (settled = true),
  );
  return { promise, settled: () => settled };
}

interface PeerFields {
  remoteAddress?: string;
  localAddress?: string;
  destroyed?: boolean;
  readableEnded?: boolean;
}

/** An accepted socket's four address fields and its two end states; `end` and `close` are emitted by hand. */
function peer(remotePort = 46498, fields: PeerFields = {}): Socket {
  return Object.assign(new EventEmitter(), {
    remoteAddress: "127.0.0.1",
    remotePort,
    localAddress: "127.0.0.1",
    localPort: 3128,
    destroyed: false,
    readableEnded: false,
    ...fields,
  }) as unknown as Socket;
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the client's line, over written tables", () => {
  it("the client's line of 127.0.0.1:46498 → 127.0.0.1:3128 (0100007F:B5A2 0100007F:0C38) answers its uid", async () => {
    const { lookup, reads } = lookupOver({ [TCP]: [HEADER, LISTENER, SERVER_END, CLIENT_END] });
    expect(await lookup(peer())).toBe(1001);
    expect(reads).toEqual([TCP]);
  });

  it("the server's own mirrored line alone answers nothing", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, LISTENER, SERVER_END],
      [TCP6]: [HEADER6],
    });
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6]);
  });

  it("two matching lines answer nothing", async () => {
    const { lookup } = lookupOver({
      [TCP]: [HEADER, SERVER_END, CLIENT_END, line("0100007F:B5A2", "0100007F:0C38", 1002, 106)],
    });
    expect(await lookup(peer())).toBeUndefined();
  });

  it("an inode of 0 answers nothing", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, SERVER_END, line("0100007F:B5A2", "0100007F:0C38", 1001, 0, "05")],
    });
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP]);
  });

  it("a short or non-hex line is skipped", async () => {
    const short =
      "   3: 0100007F:B5A2 0100007F:0C38 01 00000000:00000000 00:00000000 00000000  1002";
    const { lookup } = lookupOver({
      [TCP]: [
        HEADER,
        "",
        "garbage",
        short,
        line("0100007F:B5A2Z", "0100007F:0C38", 1003, 107),
        line("0100007F:B5A2", "0100007F:0C38", "0x3EB", 108),
        line("0100007F:B5A2", "0100007F:0C38", 1004, "6c"),
        CLIENT_END,
      ],
    });
    expect(await lookup(peer())).toBe(1001);
  });

  it("the pair found only in the second table, spelled 0000000000000000FFFF00000100007F, answers its uid", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, LISTENER, SERVER_END],
      [TCP6]: [
        HEADER6,
        line(
          "0000000000000000FFFF00000100007F:B5A2",
          "0000000000000000FFFF00000100007F:0C38",
          1002,
          109,
        ),
      ],
    });
    expect(await lookup(peer())).toBe(1002);
    expect(reads).toEqual([TCP, TCP6]);
  });

  it("the BE order reads 7F000001", async () => {
    const { lookup } = lookupOver(
      {
        [TCP]: [HEADER, CLIENT_END, line("7F000001:B5A2", "7F000001:0C38", 1004, 110)],
        [TCP6]: [
          HEADER6,
          line(
            "00000000000000000000FFFF7F000001:B5A3",
            "00000000000000000000FFFF7F000001:0C38",
            1005,
            111,
          ),
        ],
      },
      { order: "BE" },
    );
    expect(await Promise.all([lookup(peer(46498)), lookup(peer(46499))])).toEqual([1004, 1005]);
  });
});

describe("the lookup", () => {
  it("a remote address that is not 127.* or a platform that is not linux answers undefined without a read", async () => {
    const { lookup, lines, reads } = lookupOver({ [TCP]: [HEADER, CLIENT_END] });
    for (const remoteAddress of ["::1", "::ffff:127.0.0.1", "10.0.0.5", "128.0.0.1"]) {
      expect(await lookup(peer(46498, { remoteAddress })), remoteAddress).toBeUndefined();
    }
    expect(await lookup(peer(46498, { localAddress: "::1" }))).toBeUndefined();
    for (const platform of ["darwin", "win32", "freebsd"] as const) {
      const elsewhere = createPeerUidLookup({ lines, platform, order: "LE" });
      expect(await elsewhere(peer()), platform).toBeUndefined();
    }
    expect(reads).toEqual([]);
    expect(await lookup(peer())).toBe(1001);
  });

  it("three sockets asked in one tick cost one read of the first table", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, LISTENER, CLIENT_END, CLIENT_B5A3, CLIENT_B5A4],
    });
    const asked = [lookup(peer(46498)), lookup(peer(46499)), lookup(peer(46500))];
    expect(await Promise.all(asked)).toEqual([1001, 1002, 1003]);
    expect(reads).toEqual([TCP]);
  });

  it("a socket asked while a read runs is served by a second read", async () => {
    const held = gate();
    const { lookup, reads, reading } = lookupOver(
      { [TCP]: [HEADER, CLIENT_END, CLIENT_B5A3] },
      { gate: held.gate },
    );
    const first = lookup(peer(46498));
    await reading;
    const second = lookup(peer(46499));
    await Promise.resolve();
    expect(reads).toEqual([TCP]);
    held.open();
    expect(await Promise.all([first, second])).toEqual([1001, 1002]);
    expect(reads).toEqual([TCP, TCP]);
  });

  it("a lines that throws rejects PROXY_PEER_LOOKUP_FAILED, and the next read is served", async () => {
    let calls = 0;
    const lines: Lines = (path) => {
      calls++;
      if (calls === 1) throw new Error(FOREIGN);
      if (calls === 2) {
        return (async function* () {
          yield HEADER;
          throw new Error(FOREIGN);
        })();
      }
      return iterate(path === TCP ? [HEADER, CLIENT_END] : []);
    };
    const lookup = createPeerUidLookup({ lines, platform: "linux", order: "LE" });
    for (let fault = 0; fault < 2; fault++) {
      const err = await expectVaultError(() => lookup(peer()), ErrorCode.PROXY_PEER_LOOKUP_FAILED);
      expect(err.message).toBe("The peer lookup failed");
      expect(err.statusCode).toBe(503);
    }
    expect(await lookup(peer())).toBe(1001);
  });

  it("a missing second table (ENOENT on /proc/net/tcp6) reads as empty; ENOENT on the first table and any other failure of the second stay the fault", async () => {
    const failure = (path: string, code: string): Error =>
      Object.assign(new Error(`${code}: no such file or directory, open '${path}'`), { code });
    const ways: Record<string, (err: Error) => AsyncIterable<string>> = {
      "thrown by lines": (err) => {
        throw err;
      },
      "rejected by the first next()": (err) => ({
        [Symbol.asyncIterator]: () => ({ next: () => Promise.reject(err) }),
      }),
    };
    for (const [way, fail] of Object.entries(ways)) {
      const failing =
        (failingPath: string, code: string): Lines =>
        (path) =>
          path === failingPath
            ? fail(failure(path, code))
            : iterate(path === TCP ? [HEADER, CLIENT_END] : []);
      const noTcp6 = createPeerUidLookup({
        lines: failing(TCP6, "ENOENT"),
        platform: "linux",
        order: "LE",
      });
      expect(await Promise.all([noTcp6(peer(46498)), noTcp6(peer(46499))]), way).toEqual([
        1001,
        undefined,
      ]);
      for (const [path, code] of [
        [TCP, "ENOENT"],
        [TCP6, "EACCES"],
      ] as const) {
        const lookup = createPeerUidLookup({
          lines: failing(path, code),
          platform: "linux",
          order: "LE",
        });
        await expectVaultError(() => lookup(peer(46499)), ErrorCode.PROXY_PEER_LOOKUP_FAILED);
      }
    }
  });

  it("a lines that never ends rejects PROXY_PEER_LOOKUP_FAILED at timeoutMs under a faked clock, and the next read is served", async () => {
    vi.useFakeTimers();
    const signals: AbortSignal[] = [];
    const lines: Lines = (path, signal) => {
      signals.push(signal);
      return signals.length === 1 ? endless() : iterate(path === TCP ? [HEADER, CLIENT_END] : []);
    };
    const lookup = createPeerUidLookup({ lines, platform: "linux", order: "LE" });
    const bounded = createPeerUidLookup({
      lines: () => endless(),
      platform: "linux",
      order: "LE",
      timeoutMs: 50,
    });
    const asked = [tracked(lookup(peer())), tracked(bounded(peer()))];
    await vi.advanceTimersByTimeAsync(49);
    expect(asked.map(({ settled }) => settled())).toEqual([false, false]);
    await vi.advanceTimersByTimeAsync(1);
    expect(asked.map(({ settled }) => settled())).toEqual([false, true]);
    await vi.advanceTimersByTimeAsync(PROXY_PEER_LOOKUP_TIMEOUT_MS - 51);
    expect(asked.map(({ settled }) => settled())).toEqual([false, true]);
    await vi.advanceTimersByTimeAsync(1);
    expect(asked.map(({ settled }) => settled())).toEqual([true, true]);
    for (const { promise } of asked) {
      const err = await expectVaultError(() => promise, ErrorCode.PROXY_PEER_LOOKUP_FAILED);
      expect(err.message).toBe("The peer lookup failed");
    }
    expect(signals.map((signal) => signal.aborted)).toEqual([true]);
    expect(await lookup(peer())).toBe(1001);
  });

  it("a socket that emitted end or close before its read finished answers undefined", async () => {
    const held = gate();
    const { lookup, reads, reading } = lookupOver(
      { [TCP]: [HEADER, CLIENT_END, CLIENT_B5A3, CLIENT_B5A4] },
      { gate: held.gate },
    );
    const ended = peer(46498);
    const closed = peer(46499);
    const open = peer(46500);
    const asked = [lookup(ended), lookup(closed), lookup(open)];
    await reading;
    ended.emit("end");
    closed.emit("close");
    held.open();
    expect(await Promise.all(asked)).toEqual([undefined, undefined, 1003]);
    expect(await lookup(peer(46498, { readableEnded: true }))).toBeUndefined();
    expect(await lookup(peer(46499, { destroyed: true }))).toBeUndefined();
    expect(reads).toEqual([TCP]);
    expect(
      [ended, closed, open].map((s) => s.listenerCount("end") + s.listenerCount("close")),
    ).toEqual([0, 0, 0]);
  });
});
