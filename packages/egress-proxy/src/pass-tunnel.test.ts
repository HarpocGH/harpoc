import { promises as dnsPromises } from "node:dns";
import { Socket, isIP } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import {
  ErrorCode,
  MAX_PROXY_PASS_DIAL_ADDRESSES,
  PROXY_PASS_DIAL_STAGGER_MS,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { dialPass, passFloor } from "./pass-tunnel.js";
import type { PassDial } from "./pass-tunnel.js";

const PORT = 443;
const TIMEOUT_MS = 5_000;
/** Documentation addresses, the suites' stand-ins for public ones, in the resolver's order. */
const ADDRESSES = [
  "203.0.113.1",
  "203.0.113.2",
  "203.0.113.3",
  "203.0.113.4",
  "203.0.113.5",
  "203.0.113.6",
];

interface Attempt {
  address: string;
  port: number;
  socket: Socket;
}

/** Every attempt the dial made, in order: an unconnected socket the row connects, fails or leaves silent. */
let attempts: Attempt[];
let client: Socket;

function connect(address: string, port: number): Socket {
  const socket = new Socket();
  attempts.push({ address, port, socket });
  return socket;
}

const attempt = (index: number): Socket => (attempts[index] as Attempt).socket;
const addresses = (): string[] => attempts.map((each) => each.address);
const upstreamOf = (dial: PassDial): Socket | undefined =>
  "upstream" in dial ? dial.upstream : undefined;
const failure = (code: string): Error => Object.assign(new Error(code), { code });
const flushed = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** The dial over the seam, and whether it has settled. */
function dial(
  handed: readonly string[],
  timeoutMs = TIMEOUT_MS,
): { result: Promise<PassDial>; settled: () => boolean } {
  let settled = false;
  const result = dialPass(handed, PORT, timeoutMs, client, connect).finally(() => {
    settled = true;
  });
  return { result, settled: () => settled };
}

describe("dialPass — the addresses the floor validated, tried in turn within timeoutMs", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    attempts = [];
    client = new Socket();
  });

  afterEach(() => {
    vi.useRealTimers();
    client.destroy();
    for (const each of attempts) each.socket.destroy();
  });

  it("the first address refusing, the second is dialled at once and kept, with exactly one error listener: an error on it then destroys it, leaves the client open and leaves nothing unhandled", async () => {
    const { result } = dial(ADDRESSES.slice(0, 2));
    expect(addresses()).toEqual(ADDRESSES.slice(0, 1));

    attempt(0).emit("error", failure("ECONNREFUSED"));
    expect(addresses()).toEqual(ADDRESSES.slice(0, 2));
    attempt(1).emit("connect");

    expect(upstreamOf(await result)).toBe(attempt(1));
    expect(attempts.every((each) => each.port === PORT)).toBe(true);
    expect(attempt(0).destroyed).toBe(true);
    expect(attempt(1).destroyed).toBe(false);
    expect(attempt(1).listenerCount("error")).toBe(1);

    const uncaught: unknown[] = [];
    const onUncaught = (err: unknown): void => {
      uncaught.push(err);
    };
    process.on("uncaughtException", onUncaught);
    try {
      process.nextTick(() => attempt(1).emit("error", failure("ECONNRESET")));
      await flushed();
    } finally {
      process.off("uncaughtException", onUncaught);
    }
    expect(uncaught).toEqual([]);
    expect(attempt(1).destroyed).toBe(true);
    expect(client.destroyed).toBe(false);
  });

  it("the winners of two dials keep one and the same error listener: a function that holds nothing of its dial", async () => {
    const first = dial(ADDRESSES.slice(0, 1));
    attempt(0).emit("connect");
    const second = dial(ADDRESSES.slice(1, 2));
    attempt(1).emit("connect");

    expect(upstreamOf(await first.result)).toBe(attempt(0));
    expect(upstreamOf(await second.result)).toBe(attempt(1));
    expect(attempt(0).listeners("error")).toHaveLength(1);
    expect(attempt(1).listeners("error")).toHaveLength(1);
    expect(attempt(1).listeners("error")[0]).toBe(attempt(0).listeners("error")[0]);
  });

  it("the first silent, the second starts PROXY_PASS_DIAL_STAGGER_MS after it and not before; the second connects and is kept, the first's socket destroyed", async () => {
    const { result } = dial(ADDRESSES.slice(0, 2));

    vi.advanceTimersByTime(PROXY_PASS_DIAL_STAGGER_MS - 1);
    expect(addresses()).toEqual(ADDRESSES.slice(0, 1));
    vi.advanceTimersByTime(1);
    expect(addresses()).toEqual(ADDRESSES.slice(0, 2));
    attempt(1).emit("connect");

    expect(upstreamOf(await result)).toBe(attempt(1));
    expect(attempt(0).destroyed).toBe(true);
    expect(attempt(1).destroyed).toBe(false);
  });

  it("both silent until timeoutMs: the dial fails timeout then and not before, both sockets destroyed", async () => {
    const { result, settled } = dial(ADDRESSES.slice(0, 2), 1_000);

    vi.advanceTimersByTime(999);
    await flushed();
    expect(settled()).toBe(false);
    expect(addresses()).toEqual(ADDRESSES.slice(0, 2));
    vi.advanceTimersByTime(1);

    expect(await result).toStrictEqual({ failed: "timeout" });
    expect(attempts.map((each) => each.socket.destroyed)).toEqual([true, true]);
  });

  it.each([
    ["ETIMEDOUT", "EACCES", "ECONNREFUSED", "refused"],
    ["ECONNREFUSED", "ETIMEDOUT", "EACCES", undefined],
  ])(
    "three addresses failing %s, %s and %s in turn: each failure starts the next at once, and the dial fails with the last one's class, %s",
    async (first, second, third, reported) => {
      const { result } = dial(ADDRESSES.slice(0, 3));

      attempt(0).emit("error", failure(first));
      attempt(1).emit("error", failure(second));
      attempt(2).emit("error", failure(third));

      expect(await result).toStrictEqual({ failed: reported });
      expect(addresses()).toEqual(ADDRESSES.slice(0, 3));
    },
  );

  it("five addresses handed: MAX_PROXY_PASS_DIAL_ADDRESSES of them attempted, the fifth never dialled", async () => {
    const { result } = dial(ADDRESSES.slice(0, 5), 10_000);

    vi.advanceTimersByTime(PROXY_PASS_DIAL_STAGGER_MS * 5);
    expect(addresses()).toEqual(ADDRESSES.slice(0, MAX_PROXY_PASS_DIAL_ADDRESSES));
    for (const each of [...attempts]) each.socket.emit("error", failure("ECONNREFUSED"));

    expect(await result).toStrictEqual({ failed: "refused" });
    expect(addresses()).toEqual(ADDRESSES.slice(0, MAX_PROXY_PASS_DIAL_ADDRESSES));
  });

  it("a client that closes while two attempts are pending ends the dial gone: both destroyed, no attempt started after it, and a late error on either ends nothing", async () => {
    const { result } = dial(ADDRESSES.slice(0, 3));
    vi.advanceTimersByTime(PROXY_PASS_DIAL_STAGGER_MS);
    expect(addresses()).toEqual(ADDRESSES.slice(0, 2));

    client.destroy();

    expect(await result).toStrictEqual({ gone: true });
    expect(attempts.map((each) => each.socket.destroyed)).toEqual([true, true]);
    vi.advanceTimersByTime(TIMEOUT_MS);
    expect(addresses()).toEqual(ADDRESSES.slice(0, 2));
    for (const each of attempts) {
      expect(() => each.socket.emit("error", failure("ECONNRESET"))).not.toThrow();
    }
  });

  it("no address handed: the dial fails at once with no class and dials nothing", async () => {
    const { result, settled } = dial([]);
    await flushed();

    expect(settled()).toBe(true);
    expect(await result).toStrictEqual({ failed: undefined });
    expect(addresses()).toEqual([]);
  });
});

describe("passFloor — every address judged, the first MAX_PROXY_PASS_DIAL_ADDRESSES handed to the dial", () => {
  let lookup: MockInstance;
  let answers: readonly string[];
  const resolver = async (): Promise<{ address: string; family: number }[]> =>
    answers.map((address) => ({ address, family: isIP(address) }));

  beforeEach(() => {
    answers = [];
    lookup = vi
      .spyOn(dnsPromises, "lookup")
      .mockImplementation(resolver as unknown as typeof dnsPromises.lookup);
  });

  afterEach(() => {
    lookup.mockRestore();
  });

  it("a name with six public addresses: the first four, in the resolver's order, from one lookup", async () => {
    answers = ADDRESSES;

    expect(await passFloor(new URL("https://six.example"))).toEqual(
      ADDRESSES.slice(0, MAX_PROXY_PASS_DIAL_ADDRESSES),
    );
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it("a non-global address core's floor leaves public, 100.64.0.1 as the sixth of six refuses them all: SSRF_BLOCKED", async () => {
    answers = [...ADDRESSES.slice(0, 5), "100.64.0.1"];

    await expectVaultError(() => passFloor(new URL("https://six.example")), ErrorCode.SSRF_BLOCKED);
  });

  it.each([
    ["2001::/32", "2001::1"],
    ["2001:2::/48", "2001:2::1"],
    ["100::/64", "100::1"],
    ["5f00::/16", "5f00::1"],
  ])("[%s] %s is SSRF_BLOCKED", async (_range, address) => {
    await expectVaultError(
      () => passFloor(new URL(`https://[${address}]`)),
      ErrorCode.SSRF_BLOCKED,
    );
  });

  it("[2001:db8::1], a documentation address, is still admitted: the dial is handed it", async () => {
    expect(await passFloor(new URL("https://[2001:db8::1]"))).toEqual(["2001:db8::1"]);
    expect(lookup).not.toHaveBeenCalled();
  });
});
