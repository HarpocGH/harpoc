import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionFile } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { allZero } from "../__fixtures__/buffers.js";
import { deferred } from "../__fixtures__/render-suite.js";
import type { SessionKeyProtector } from "./session-key-protector.js";
import { SessionManager } from "./session-manager.js";

/**
 * The timers armed with `ms` milliseconds, by identity, until cleared. The session manager
 * captures the global `setTimeout` and `clearTimeout` at its load, so both are wrapped before
 * the imports and put back after them; `process.getActiveResourcesInfo()` also counts the
 * runner's own transient timers.
 */
const deadlineTimers = vi.hoisted(() => {
  const ms = 61_234;
  const setTimer = globalThis.setTimeout;
  const clearTimer = globalThis.clearTimeout;
  const arm = setTimer as unknown as (
    handler: () => void,
    delay?: number,
    ...args: unknown[]
  ) => ReturnType<typeof setTimeout>;
  const pending = new Set<unknown>();
  let armed = 0;
  globalThis.setTimeout = ((handler: () => void, delay?: number, ...args: unknown[]) => {
    const timer = arm(handler, delay, ...args);
    if (delay === ms) {
      armed += 1;
      pending.add(timer);
    }
    return timer;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = ((timer?: Parameters<typeof clearTimeout>[0]) => {
    pending.delete(timer);
    clearTimer(timer);
  }) as typeof clearTimeout;
  return { ms, setTimer, clearTimer, pending, armedCount: (): number => armed };
});
globalThis.setTimeout = deadlineTimers.setTimer;
globalThis.clearTimeout = deadlineTimers.clearTimer;

const DEADLINE_MS = 50;
const SESSION_KEY_BYTES = Buffer.from("harpoc-deadline-row-session-key!");
const WRAP = Buffer.from("WRAP:");

const b64 = (text: string): string => Buffer.from(text).toString("base64");

function session(): SessionFile {
  return SessionManager.createSessionData(
    "01890000-0000-7000-8000-000000000001",
    "vault-1",
    SESSION_KEY_BYTES.toString("base64"),
    b64("a"),
    b64("b"),
    b64("c"),
    b64("d"),
    b64("e"),
    b64("f"),
    b64("g"),
    b64("h"),
    b64("i"),
  );
}

/**
 * A keystore-scheme protector that wraps by a prefix; where the row sets an
 * answer, a call answers that promise instead. Records each key `protect` is
 * handed, by reference, and counts the `unprotect` calls.
 */
class HeldProtector implements SessionKeyProtector {
  readonly scheme = "dpapi" as const;
  readonly handed: Uint8Array[] = [];
  unprotectCalls = 0;
  protectAnswer: Promise<Uint8Array> | null = null;
  unprotectAnswer: Promise<Uint8Array> | null = null;

  protect(key: Uint8Array): Promise<Uint8Array> {
    this.handed.push(key);
    return (
      this.protectAnswer ?? Promise.resolve(new Uint8Array(Buffer.concat([WRAP, Buffer.from(key)])))
    );
  }

  unprotect(blob: Uint8Array): Promise<Uint8Array> {
    this.unprotectCalls += 1;
    return (
      this.unprotectAnswer ??
      Promise.resolve(new Uint8Array(Buffer.from(blob).subarray(WRAP.length)))
    );
  }
}

const never = (): Promise<Uint8Array> => new Promise<Uint8Array>(() => undefined);

function rejectedLater(): { promise: Promise<Uint8Array>; reject: (err: Error) => void } {
  let reject: (err: Error) => void = () => undefined;
  const promise = new Promise<Uint8Array>((_, settle) => {
    reject = settle;
  });
  return { promise, reject };
}

/** A refusal already marked handled, so it may wait for the call that reads it. */
function refused(): Promise<Uint8Array> {
  const refusal = Promise.reject<Uint8Array>(new Error("the keystore refused"));
  refusal.catch(() => undefined);
  return refusal;
}

async function unhandledRejectionsDuring(run: () => Promise<void>): Promise<number> {
  let seen = 0;
  const onRejection = (): void => {
    seen += 1;
  };
  process.on("unhandledRejection", onRejection);
  try {
    await run();
    await new Promise<void>((resolve) => setImmediate(resolve));
  } finally {
    process.removeListener("unhandledRejection", onRejection);
  }
  return seen;
}

let dir: string;
let sessionPath: string;
let protector: HeldProtector;
let manager: SessionManager;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-deadline-"));
  sessionPath = join(dir, "session.json");
  protector = new HeldProtector();
  manager = new SessionManager(sessionPath, { protector, protectorTimeoutMs: DEADLINE_MS });
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("protect under the deadline", () => {
  it("a protect that never settles: writeSession rejects SESSION_KEYSTORE_UNAVAILABLE, no session file and no temporary copy, the handed key zero", async () => {
    protector.protectAnswer = never();

    await expectVaultError(
      () => manager.writeSession(session()),
      ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
    );

    expect(existsSync(sessionPath)).toBe(false);
    expect(readdirSync(dir)).toEqual([]);
    expect(protector.handed).toHaveLength(1);
    const handed = protector.handed[0] as Uint8Array;
    expect(handed).toHaveLength(SESSION_KEY_BYTES.length);
    expect(allZero(handed)).toBe(true);
  });

  it("a protect that rejects after the deadline leaves no unhandled rejection", async () => {
    const late = rejectedLater();
    protector.protectAnswer = late.promise;

    const unhandled = await unhandledRejectionsDuring(async () => {
      await expectVaultError(
        () => manager.writeSession(session()),
        ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
      );
      late.reject(new Error("keystore helper gone"));
    });

    expect(unhandled).toBe(0);
  });
});

describe("unprotect under the deadline", () => {
  beforeEach(async () => {
    await manager.writeSession(session());
  });

  it("an unprotect that never settles: readSession resolves null", async () => {
    protector.unprotectAnswer = never();

    await expect(manager.readSession()).resolves.toBeNull();

    expect(protector.unprotectCalls).toBe(1);
  });

  it("an unprotect that answers a key after the deadline: that key is all zero one tick later", async () => {
    const answer = deferred<Uint8Array>();
    protector.unprotectAnswer = answer.promise;
    await expect(manager.readSession()).resolves.toBeNull();
    expect(protector.unprotectCalls).toBe(1);
    const late = new Uint8Array(SESSION_KEY_BYTES);

    answer.resolve(late);
    await new Promise<void>((resolve) => setImmediate(resolve));

    expect(allZero(late)).toBe(true);
  });

  it("an unprotect that rejects after the deadline leaves no unhandled rejection", async () => {
    const late = rejectedLater();
    protector.unprotectAnswer = late.promise;

    const unhandled = await unhandledRejectionsDuring(async () => {
      await expect(manager.readSession()).resolves.toBeNull();
      late.reject(new Error("keystore helper gone"));
    });

    expect(protector.unprotectCalls).toBe(1);
    expect(unhandled).toBe(0);
  });
});

describe("a protector outside its type, and the deadline's timer", () => {
  const storedKey = SESSION_KEY_BYTES.toString("base64");

  beforeEach(() => {
    deadlineTimers.pending.clear();
  });

  it("a protector that answers a plain Uint8Array: the write and the read succeed as under await, and no deadline timer is left", async () => {
    const plain: SessionKeyProtector = {
      scheme: "dpapi",
      protect: (key) =>
        new Uint8Array(Buffer.concat([WRAP, Buffer.from(key)])) as unknown as Promise<Uint8Array>,
      unprotect: (blob) =>
        new Uint8Array(Buffer.from(blob).subarray(WRAP.length)) as unknown as Promise<Uint8Array>,
    };
    const patient = new SessionManager(sessionPath, {
      protector: plain,
      protectorTimeoutMs: deadlineTimers.ms,
    });
    const armedBefore = deadlineTimers.armedCount();

    await patient.writeSession(session());
    const read = await patient.readSession();

    expect(read !== null && read.session_key === storedKey).toBe(true);
    expect(deadlineTimers.armedCount() - armedBefore).toBe(2);
    expect(deadlineTimers.pending.size).toBe(0);
  });

  it.each(["protect", "unprotect"] as const)(
    "a %s whose late answer is no Uint8Array leaves nothing unhandled",
    async (step) => {
      if (step === "unprotect") await manager.writeSession(session());
      const answer = deferred<Uint8Array>();
      if (step === "protect") protector.protectAnswer = answer.promise;
      else protector.unprotectAnswer = answer.promise;

      const unhandled = await unhandledRejectionsDuring(async () => {
        if (step === "protect") {
          await expectVaultError(
            () => manager.writeSession(session()),
            ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
          );
        } else {
          await expect(manager.readSession()).resolves.toBeNull();
        }
        answer.resolve("a late answer" as unknown as Uint8Array);
      });

      expect(unhandled).toBe(0);
    },
  );

  it.each(["answers", "refuses"] as const)(
    "the timer cleared on settle: after a protect and an unprotect that %s, no deadline timer is pending",
    async (outcome) => {
      await manager.writeSession(session());
      const patient = new SessionManager(sessionPath, {
        protector,
        protectorTimeoutMs: deadlineTimers.ms,
      });
      const armedBefore = deadlineTimers.armedCount();

      if (outcome === "answers") {
        await patient.writeSession(session());
        expect((await patient.readSession()) !== null).toBe(true);
      } else {
        protector.protectAnswer = refused();
        await expectVaultError(
          () => patient.writeSession(session()),
          ErrorCode.SESSION_KEYSTORE_UNAVAILABLE,
        );
        protector.unprotectAnswer = refused();
        expect(await patient.readSession()).toBeNull();
      }

      expect(deadlineTimers.armedCount() - armedBefore).toBe(2);
      expect(deadlineTimers.pending.size).toBe(0);
    },
  );
});
