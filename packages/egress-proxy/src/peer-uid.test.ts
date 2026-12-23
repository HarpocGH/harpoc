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
  sl = 7,
): string {
  return `${String(sl).padStart(4)}: ${local} ${remote} ${state} 00000000:00000000 00:00000000 00000000 ${String(uid).padStart(5)}        0 ${String(inode)} 1 0000000000000000 20 4 30 10 -1`;
}

/** 127.0.0.1:3128 accepted from 127.0.0.1:46498 (B5A2), :46499 (B5A3) and :46500 (B5A4). */
const LISTENER = line("0100007F:0C38", "00000000:0000", 1000, 101, "0A");
const SERVER_END = line("0100007F:0C38", "0100007F:B5A2", 1000, 102);
const CLIENT_END = line("0100007F:B5A2", "0100007F:0C38", 1001, 103);
const CLIENT_B5A3 = line("0100007F:B5A3", "0100007F:0C38", 1002, 104);
const CLIENT_B5A4 = line("0100007F:B5A4", "0100007F:0C38", 1003, 105);
const CLIENT_END_AGAIN = line("0100007F:B5A2", "0100007F:0C38", 1001, 103, "01", 27);
const CLIENT_END_CLOSED = line("0100007F:B5A2", "0100007F:0C38", 1001, 0, "05");
const CLIENT_MAPPED = line(
  "0000000000000000FFFF00000100007F:B5A2",
  "0000000000000000FFFF00000100007F:0C38",
  1004,
  112,
);
const NO_CLIENT = { [TCP]: [HEADER, LISTENER, SERVER_END], [TCP6]: [HEADER6] };

const inTcp = (uid: number, inode: number, state = "01"): string =>
  line("0100007F:B5A2", "0100007F:0C38", uid, inode, state);
const inTcp6 = (uid: number, inode: number, state = "01"): string =>
  line(
    "0000000000000000FFFF00000100007F:B5A2",
    "0000000000000000FFFF00000100007F:0C38",
    uid,
    inode,
    state,
  );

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

type Tables = Record<string, readonly string[]>;

/**
 * Tables served scan by scan: a path's n-th read lists `scans[n]`'s lines for it, a
 * read past the last scan that scan's. `at[k]` runs as the k-th read of either
 * path, counted from 0, begins, and that read lists nothing until what it returns
 * settles.
 */
function scripted(
  scans: readonly Tables[],
  at: Record<number, () => Promise<void> | undefined> = {},
) {
  const reads: string[] = [];
  const lines: Lines = (path) => {
    const nth = reads.filter((read) => read === path).length;
    const began = at[reads.length];
    reads.push(path);
    const scan = scans[Math.min(nth, scans.length - 1)] ?? {};
    return iterate(scan[path] ?? [], began?.());
  };
  return { reads, lines, lookup: createPeerUidLookup({ lines, platform: "linux", order: "LE" }) };
}

const listeners = (socket: Socket): number =>
  socket.listenerCount("end") + socket.listenerCount("close");

const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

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
    expect(reads).toEqual([TCP, TCP6]);
  });

  it("the server's own mirrored line alone answers nothing", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, LISTENER, SERVER_END],
      [TCP6]: [HEADER6],
    });
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
  });

  it("two matching lines answer nothing", async () => {
    const { lookup } = lookupOver({
      [TCP]: [HEADER, SERVER_END, CLIENT_END, line("0100007F:B5A2", "0100007F:0C38", 1002, 106)],
    });
    expect(await lookup(peer())).toBeUndefined();
  });

  it("an inode of 0 answers nothing", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, SERVER_END, inTcp(1001, 0)],
    });
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6]);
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

describe("a line the kernel lists twice in one read, over written tables", () => {
  it("the same line twice, adjacent and apart, names its uid", async () => {
    const ways: [string, Tables, number, string[]][] = [
      ["adjacent", { [TCP]: [HEADER, SERVER_END, CLIENT_END, CLIENT_END] }, 1001, [TCP, TCP6]],
      [
        "apart, the second under another sl",
        { [TCP]: [HEADER, CLIENT_END, LISTENER, SERVER_END, CLIENT_B5A3, CLIENT_END_AGAIN] },
        1001,
        [TCP, TCP6],
      ],
      [
        "three times",
        { [TCP]: [HEADER, CLIENT_END, CLIENT_END_AGAIN, CLIENT_B5A3, CLIENT_END] },
        1001,
        [TCP, TCP6],
      ],
      [
        "in the second table",
        { ...NO_CLIENT, [TCP6]: [HEADER6, CLIENT_MAPPED, CLIENT_MAPPED] },
        1004,
        [TCP, TCP6],
      ],
    ];
    for (const [way, byPath, uid, read] of ways) {
      const { lookup, reads } = lookupOver(byPath);
      expect(await lookup(peer()), way).toBe(uid);
      expect(reads, way).toEqual(read);
    }
    const both = lookupOver({
      [TCP]: [HEADER, CLIENT_END, CLIENT_B5A3, CLIENT_END_AGAIN, CLIENT_B5A3],
    });
    expect(await Promise.all([both.lookup(peer(46498)), both.lookup(peer(46499))])).toEqual([
      1001, 1002,
    ]);
  });

  it("the same columns with another inode names nobody", async () => {
    const other = line("0100007F:B5A2", "0100007F:0C38", 1001, 106);
    const listings = [
      [CLIENT_END, other],
      [other, CLIENT_END, CLIENT_END_AGAIN],
      [CLIENT_END, CLIENT_END_AGAIN, other],
      [CLIENT_END, CLIENT_END_CLOSED],
      [CLIENT_END_CLOSED, CLIENT_END],
    ];
    for (const [index, listed] of listings.entries()) {
      const { lookup, reads } = lookupOver({ [TCP]: [HEADER, SERVER_END, ...listed] });
      expect(await lookup(peer()), `listing ${index}`).toBeUndefined();
      expect(reads, `listing ${index}`).toEqual([TCP, TCP6]);
    }
  });

  it("the same inode with another uid names nobody", async () => {
    const other = line("0100007F:B5A2", "0100007F:0C38", 1002, 103);
    const listings = [
      [CLIENT_END, other],
      [other, CLIENT_END],
      [CLIENT_END, CLIENT_END_AGAIN, other],
    ];
    for (const [index, listed] of listings.entries()) {
      const { lookup, reads } = lookupOver({ [TCP]: [HEADER, SERVER_END, ...listed] });
      expect(await lookup(peer()), `listing ${index}`).toBeUndefined();
      expect(reads, `listing ${index}`).toEqual([TCP, TCP6]);
    }
  });

  it("a line with inode 0 listed twice names nobody", async () => {
    const unheld = inTcp(1001, 0);
    const listings = [
      [unheld, unheld],
      [unheld, LISTENER, unheld],
    ];
    for (const [index, listed] of listings.entries()) {
      const { lookup, reads } = lookupOver({ [TCP]: [HEADER, SERVER_END, ...listed] });
      expect(await lookup(peer()), `listing ${index}`).toBeUndefined();
      expect(reads, `listing ${index}`).toEqual([TCP, TCP6]);
    }
  });
});

describe("a line the kernel leaves out of one read, over written tables", () => {
  const LISTED = {
    ...NO_CLIENT,
    [TCP]: [HEADER, LISTENER, SERVER_END, CLIENT_END, CLIENT_B5A3, CLIENT_B5A4],
  };

  it("a line absent from the first read of both tables and present in the second names its uid, with the reads counted", async () => {
    const first = scripted([NO_CLIENT, LISTED]);
    expect(await first.lookup(peer())).toBe(1001);
    expect(first.reads).toEqual([TCP, TCP6, TCP, TCP6]);

    const mapped = scripted([NO_CLIENT, { ...NO_CLIENT, [TCP6]: [HEADER6, CLIENT_MAPPED] }]);
    expect(await mapped.lookup(peer())).toBe(1004);
    expect(mapped.reads).toEqual([TCP, TCP6, TCP, TCP6]);
  });

  it("a line absent from both reads names nobody after exactly two reads of each table it reads, never a third", async () => {
    const { lookup, reads } = scripted([NO_CLIENT, NO_CLIENT, LISTED]);
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
    expect(await lookup(peer())).toBe(1001);
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6, TCP, TCP6]);
  });

  it("three lookups no line named cost one second read of each table between them", async () => {
    const { lookup, reads } = scripted([
      NO_CLIENT,
      { ...NO_CLIENT, [TCP]: [HEADER, CLIENT_END, CLIENT_B5A3] },
    ]);
    const asked = [lookup(peer(46498)), lookup(peer(46499)), lookup(peer(46500))];
    expect(await Promise.all(asked)).toEqual([1001, 1002, undefined]);
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
  });

  it("a connection that ends or closes between the two reads names nobody and is not read a second time", async () => {
    const ended = peer(46498);
    const closed = peer(46499);
    const { lookup, reads } = scripted([NO_CLIENT, LISTED], {
      1: () => {
        ended.emit("end");
        closed.emit("close");
        return undefined;
      },
    });
    expect(await Promise.all([lookup(ended), lookup(closed)])).toEqual([undefined, undefined]);
    expect(reads).toEqual([TCP, TCP6]);
    expect([ended, closed].map(listeners)).toEqual([0, 0]);
  });

  it("a connection that ends or closes during the second read names nobody, though that read lists its line", async () => {
    const ended = peer(46498);
    const closed = peer(46499);
    const open = peer(46500);
    const { lookup, reads } = scripted([NO_CLIENT, LISTED], {
      2: () => {
        ended.emit("end");
        closed.emit("close");
        return undefined;
      },
    });
    const asked = [lookup(ended), lookup(closed), lookup(open)];
    expect(await Promise.all(asked)).toEqual([undefined, undefined, 1003]);
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
    expect([ended, closed, open].map(listeners)).toEqual([0, 0, 0]);
  });

  it("a lookup the first read named is answered while the second read runs for another", async () => {
    const held = gate();
    const { lookup, reads } = scripted([{ ...NO_CLIENT, [TCP]: [HEADER, CLIENT_B5A3] }, LISTED], {
      2: () => held.gate,
    });
    const named = tracked(lookup(peer(46499)));
    const unnamed = tracked(lookup(peer(46498)));
    await flushed();
    expect([named.settled(), unnamed.settled()]).toEqual([true, false]);
    expect(reads).toEqual([TCP, TCP6, TCP]);
    held.open();
    expect(await Promise.all([named.promise, unnamed.promise])).toEqual([1002, 1001]);
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
  });

  it("a second read that fails rejects PROXY_PEER_LOOKUP_FAILED for the lookups it reads for, the one the first read named answered; the next read is served", async () => {
    const faults: [number, Error][] = [
      [3, new Error(FOREIGN)],
      [4, Object.assign(new Error(FOREIGN), { code: "EACCES" })],
    ];
    for (const [failing, fault] of faults) {
      const reads: string[] = [];
      const lines: Lines = (path) => {
        reads.push(path);
        if (reads.length === failing) throw fault;
        return iterate(path === TCP ? [HEADER, CLIENT_B5A3] : [HEADER6]);
      };
      const lookup = createPeerUidLookup({ lines, platform: "linux", order: "LE" });
      const unnamed = tracked(lookup(peer(46498)));
      expect(await lookup(peer(46499)), `read ${failing}`).toBe(1002);
      const err = await expectVaultError(() => unnamed.promise, ErrorCode.PROXY_PEER_LOOKUP_FAILED);
      expect(err.message).toBe("The peer lookup failed");
      expect(err.statusCode).toBe(503);
      expect(reads, `read ${failing}`).toEqual([TCP, TCP6, TCP, TCP6].slice(0, failing));
      expect(await lookup(peer(46499)), `read ${failing}`).toBe(1002);
    }
  });

  it("a second read that outlasts the bound rejects PROXY_PEER_LOOKUP_FAILED at timeoutMs from its first read's start, under a faked clock; the next read is served", async () => {
    vi.useFakeTimers();
    const signals: AbortSignal[] = [];
    const lines: Lines = (path, signal) => {
      signals.push(signal);
      if (signals.length === 1) {
        const slow = new Promise<void>((resolve) => setTimeout(resolve, 30));
        return iterate([HEADER, CLIENT_B5A3], slow);
      }
      if (signals.length === 3) return endless();
      return iterate(path === TCP ? [HEADER, CLIENT_B5A3] : [HEADER6]);
    };
    const lookup = createPeerUidLookup({
      lines,
      platform: "linux",
      order: "LE",
      timeoutMs: 50,
    });
    const named = tracked(lookup(peer(46499)));
    const unnamed = tracked(lookup(peer(46498)));
    const settled = (): boolean[] => [named.settled(), unnamed.settled()];
    await vi.advanceTimersByTimeAsync(29);
    expect(settled()).toEqual([false, false]);
    await vi.advanceTimersByTimeAsync(1);
    expect(settled()).toEqual([true, false]);
    expect(signals).toHaveLength(3);
    await vi.advanceTimersByTimeAsync(19);
    expect(settled()).toEqual([true, false]);
    await vi.advanceTimersByTimeAsync(1);
    expect(settled()).toEqual([true, true]);
    expect(await named.promise).toBe(1002);
    const err = await expectVaultError(() => unnamed.promise, ErrorCode.PROXY_PEER_LOOKUP_FAILED);
    expect(err.message).toBe("The peer lookup failed");
    expect(signals.map((signal) => signal.aborted)).toEqual([true, true, true]);
    expect(await lookup(peer(46499))).toBe(1002);
    expect(signals.map((signal) => signal.aborted)).toEqual([true, true, true, false, false]);
  });

  it("lookups that wait while a read runs are still served by one read each", async () => {
    const waited: Promise<number | undefined>[] = [];
    const table = scripted([NO_CLIENT, { ...NO_CLIENT, [TCP]: [HEADER, CLIENT_END] }, LISTED], {
      0: () => {
        waited.push(table.lookup(peer(46499)));
        return undefined;
      },
      2: () => {
        waited.push(table.lookup(peer(46500)));
        return undefined;
      },
    });
    expect(await table.lookup(peer(46498))).toBe(1001);
    expect(await Promise.all(waited)).toEqual([1002, 1003]);
    expect(table.reads).toEqual([TCP, TCP6, TCP, TCP6, TCP, TCP6]);
  });
});

describe("the two tables counted together, over written tables", () => {
  it("a line in /proc/net/tcp and a line of another uid in /proc/net/tcp6 name nobody", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, SERVER_END, CLIENT_END],
      [TCP6]: [HEADER6, inTcp6(1002, 103)],
    });
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6]);
  });

  it("a line in /proc/net/tcp and a line of the same uid with another inode in /proc/net/tcp6 name nobody", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, SERVER_END, CLIENT_END],
      [TCP6]: [HEADER6, inTcp6(1001, 106)],
    });
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6]);
  });

  it("the mirror names nobody: the declared uid's line in /proc/net/tcp6, another socket's in /proc/net/tcp", async () => {
    const others = [inTcp(1002, 106), inTcp(1002, 103), inTcp(1001, 106)];
    for (const [index, other] of others.entries()) {
      const { lookup, reads } = lookupOver({
        [TCP]: [HEADER, SERVER_END, other],
        [TCP6]: [HEADER6, inTcp6(1001, 103)],
      });
      expect(await lookup(peer()), `other ${index}`).toBeUndefined();
      expect(reads, `other ${index}`).toEqual([TCP, TCP6]);
    }
  });

  it("a line of the second scan in /proc/net/tcp and another socket's in /proc/net/tcp6 name nobody", async () => {
    const { lookup, reads } = scripted([
      NO_CLIENT,
      { [TCP]: [HEADER, SERVER_END, CLIENT_END], [TCP6]: [HEADER6, inTcp6(1002, 106)] },
    ]);
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
  });

  it("the same uid and inode in both tables count once, and with inode 0 name nobody", async () => {
    const once = lookupOver({
      [TCP]: [HEADER, SERVER_END, CLIENT_END],
      [TCP6]: [HEADER6, inTcp6(1001, 103)],
    });
    expect(await once.lookup(peer())).toBe(1001);
    expect(once.reads).toEqual([TCP, TCP6]);
    const unheld = lookupOver({
      [TCP]: [HEADER, SERVER_END, inTcp(1001, 0)],
      [TCP6]: [HEADER6, inTcp6(1001, 0)],
    });
    expect(await unheld.lookup(peer())).toBeUndefined();
    expect(unheld.reads).toEqual([TCP, TCP6]);
  });

  it("a lookup its line in /proc/net/tcp names still reads /proc/net/tcp6: each table once a scan", async () => {
    const one = lookupOver({ ...NO_CLIENT, [TCP]: [HEADER, LISTENER, SERVER_END, CLIENT_END] });
    expect(await one.lookup(peer())).toBe(1001);
    expect(one.reads).toEqual([TCP, TCP6]);

    const three = lookupOver({
      [TCP]: [HEADER, LISTENER, SERVER_END, CLIENT_END],
      [TCP6]: [
        HEADER6,
        line(
          "0000000000000000FFFF00000100007F:B5A3",
          "0000000000000000FFFF00000100007F:0C38",
          1002,
          104,
        ),
      ],
    });
    const asked = [three.lookup(peer(46498)), three.lookup(peer(46499)), three.lookup(peer(46500))];
    expect(await Promise.all(asked)).toEqual([1001, 1002, undefined]);
    expect(three.reads).toEqual([TCP, TCP6, TCP, TCP6]);
  });

  it("a missing /proc/net/tcp6 (ENOENT) beside a line in /proc/net/tcp still names it; any other failure of it rejects PROXY_PEER_LOOKUP_FAILED", async () => {
    const failing = (code: string) => {
      const reads: string[] = [];
      const lines: Lines = (path) => {
        reads.push(path);
        if (path === TCP6) throw Object.assign(new Error(FOREIGN), { code });
        return iterate([HEADER, SERVER_END, CLIENT_END]);
      };
      return { reads, lookup: createPeerUidLookup({ lines, platform: "linux", order: "LE" }) };
    };
    const missing = failing("ENOENT");
    expect(await missing.lookup(peer())).toBe(1001);
    expect(missing.reads).toEqual([TCP, TCP6]);
    const unreadable = failing("EACCES");
    const err = await expectVaultError(
      () => unreadable.lookup(peer()),
      ErrorCode.PROXY_PEER_LOOKUP_FAILED,
    );
    expect(err.message).toBe("The peer lookup failed");
    expect(unreadable.reads).toEqual([TCP, TCP6]);
  });

  it("a /proc/net/tcp6 that never ends rejects PROXY_PEER_LOOKUP_FAILED at timeoutMs for a lookup with a line in /proc/net/tcp, under a faked clock", async () => {
    vi.useFakeTimers();
    const signals: AbortSignal[] = [];
    const lines: Lines = (path, signal) => {
      signals.push(signal);
      return path === TCP6 ? endless() : iterate([HEADER, SERVER_END, CLIENT_END]);
    };
    const lookup = createPeerUidLookup({ lines, platform: "linux", order: "LE", timeoutMs: 50 });
    const asked = tracked(lookup(peer()));
    await vi.advanceTimersByTimeAsync(49);
    expect(asked.settled()).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(asked.settled()).toBe(true);
    await expectVaultError(() => asked.promise, ErrorCode.PROXY_PEER_LOOKUP_FAILED);
    expect(signals.map((signal) => signal.aborted)).toEqual([true, true]);
  });
});

describe("the state of the line, over written tables", () => {
  it("one line in state 02, a connecting socket's, with a uid and an inode names nobody; in state 01 it names its uid", async () => {
    const tables: [string, (state: string) => Tables, number][] = [
      [
        "/proc/net/tcp",
        (state) => ({ [TCP]: [HEADER, SERVER_END, inTcp(1001, 103, state)] }),
        1001,
      ],
      [
        "/proc/net/tcp6",
        (state) => ({ ...NO_CLIENT, [TCP6]: [HEADER6, inTcp6(1004, 112, state)] }),
        1004,
      ],
    ];
    for (const [table, listed, uid] of tables) {
      const connecting = lookupOver(listed("02"));
      expect(await connecting.lookup(peer()), table).toBeUndefined();
      expect(connecting.reads, table).toEqual([TCP, TCP6]);
      expect(await lookupOver(listed("01")).lookup(peer()), table).toBe(uid);
    }
  });

  it.each(["03", "04", "05", "06", "07", "08", "09", "0A", "0B", "0C", "0D"])(
    "a line in state %s with a uid and an inode names nobody",
    async (state) => {
      const first = lookupOver({ [TCP]: [HEADER, SERVER_END, inTcp(1001, 103, state)] });
      expect(await first.lookup(peer())).toBeUndefined();
      expect(first.reads).toEqual([TCP, TCP6]);
      const second = lookupOver({ ...NO_CLIENT, [TCP6]: [HEADER6, inTcp6(1004, 112, state)] });
      expect(await second.lookup(peer())).toBeUndefined();
      expect(second.reads).toEqual([TCP, TCP6]);
    },
  );

  it("an established line beside the same socket's line in another state names nobody", async () => {
    const listings: Tables[] = [
      { [TCP]: [HEADER, SERVER_END, CLIENT_END, inTcp(1001, 103, "04")] },
      { [TCP]: [HEADER, inTcp(1001, 103, "02"), SERVER_END, CLIENT_END] },
      { [TCP]: [HEADER, CLIENT_END, inTcp(1001, 103, "08"), CLIENT_END_AGAIN] },
      { [TCP]: [HEADER, SERVER_END, CLIENT_END], [TCP6]: [HEADER6, inTcp6(1001, 103, "02")] },
      { [TCP]: [HEADER, SERVER_END, inTcp(1001, 103, "04")], [TCP6]: [HEADER6, inTcp6(1001, 103)] },
    ];
    for (const [index, byPath] of listings.entries()) {
      const { lookup, reads } = lookupOver(byPath);
      expect(await lookup(peer()), `listing ${index}`).toBeUndefined();
      expect(reads, `listing ${index}`).toEqual([TCP, TCP6]);
    }
  });

  it("a line in another state does not send the lookup into a second scan, which would list the line established", async () => {
    const connecting = {
      ...NO_CLIENT,
      [TCP]: [HEADER, LISTENER, SERVER_END, inTcp(1001, 103, "02")],
    };
    const established = { ...NO_CLIENT, [TCP]: [HEADER, LISTENER, SERVER_END, CLIENT_END] };
    const { lookup, reads } = scripted([connecting, established]);
    expect(await lookup(peer())).toBeUndefined();
    expect(reads).toEqual([TCP, TCP6]);
    expect(await lookup(peer())).toBe(1001);
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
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

  it("three sockets asked in one tick cost one read of each table", async () => {
    const { lookup, reads } = lookupOver({
      [TCP]: [HEADER, LISTENER, CLIENT_END, CLIENT_B5A3, CLIENT_B5A4],
    });
    const asked = [lookup(peer(46498)), lookup(peer(46499)), lookup(peer(46500))];
    expect(await Promise.all(asked)).toEqual([1001, 1002, 1003]);
    expect(reads).toEqual([TCP, TCP6]);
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
    expect(reads).toEqual([TCP, TCP6, TCP, TCP6]);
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
    expect(reads).toEqual([TCP, TCP6]);
    expect(
      [ended, closed, open].map((s) => s.listenerCount("end") + s.listenerCount("close")),
    ).toEqual([0, 0, 0]);
  });
});
