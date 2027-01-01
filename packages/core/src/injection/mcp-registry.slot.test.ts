import { describe, expect, it, vi } from "vitest";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectVaultError, watchUnhandled } from "@harpoc/test-utils";
import type { AuditLogger } from "../audit/audit-logger.js";
import { unwrittenRow } from "../audit/unwritten-row.js";
import { expectUnwritten } from "../__fixtures__/unwritten-row.js";
import type { McpConnectionEntry } from "./mcp-registry.js";
import { McpConnectionRegistry, OlderStateSignal } from "./mcp-registry.js";
import { fakeEntry, fakeStdio, recordingLogger } from "./__fixtures__/mcp-downstream.js";

// The slot (`connections`) has four removers. `terminate` reads and deletes
// synchronously, `closeAll` / `killAllSync` clear it under a generation bump,
// and `handleClose` is state-guarded. `acquire`'s catch was
// the one remover that deleted by key alone.
describe("McpConnectionRegistry — a failed connect frees only its own slot", () => {
  it("a connect that fails after a terminate seated its successor leaves the successor alone", async () => {
    const registry = new McpConnectionRegistry(null);
    let rejectFirst: (err: Error) => void = () => undefined;
    const first = registry.acquire(
      "s1",
      () => new Promise<McpConnectionEntry>((_, reject) => (rejectFirst = reject)),
    );
    // Frees the slot synchronously, then awaits the in-flight connect — a
    // revoke, a lazy expiry, a delete or a config update landing mid-connect.
    const terminated = registry.terminate("s1", "credential_rotated");
    const closeSecond = vi.fn().mockResolvedValue(undefined);
    const second = await registry.acquire("s1", () =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", closeSecond)),
    );
    expect(registry.get("s1")).toBe(second);

    rejectFirst(new Error("initialize timed out"));
    await expect(first).rejects.toThrow("initialize timed out");
    await terminated;

    // The successor is still the seated connect: a third acquire reuses it
    // and calls no factory.
    const third = await registry.acquire("s1", () =>
      Promise.reject(new Error("must reuse, not reconnect")),
    );
    expect(third).toBe(second);
    expect(registry.get("s1")).toBe(second);
    expect(closeSecond).toHaveBeenCalledTimes(0);

    await registry.closeAll("test_cleanup");
    expect(closeSecond).toHaveBeenCalledTimes(1);
  });

  it("control: a failed connect with no successor frees its slot, and the next acquire connects fresh", async () => {
    const registry = new McpConnectionRegistry(null);
    await expect(
      registry.acquire("s1", () => Promise.reject(new Error("spawn failed"))),
    ).rejects.toThrow("spawn failed");
    expect(registry.get("s1")).toBeUndefined();

    const factory = vi.fn(() =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", vi.fn().mockResolvedValue(undefined))),
    );
    const entry = await registry.acquire("s1", factory);
    expect(factory).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBe(entry);

    await registry.closeAll("test_cleanup");
  });
});

// The success-path sibling: `connect` publishes only while the
// slot holds no OTHER connect for the secret. An empty slot still publishes —
// the terminate that freed it awaits this connect and closes it with its row.
describe("McpConnectionRegistry — a connect publishes only while its slot is its own", () => {
  it("a connect that resolves after a terminate seated its successor is torn down, never published", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    let resolveFirst: (entry: McpConnectionEntry) => void = () => undefined;
    const first = registry.acquire(
      "s1",
      () => new Promise<McpConnectionEntry>((resolve) => (resolveFirst = resolve)),
    );
    // Frees the slot synchronously, then awaits the in-flight connect.
    const terminated = registry.terminate("s1", "secret_revoked");
    const closeSecond = vi.fn().mockResolvedValue(undefined);
    const second = await registry.acquire("s1", () =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", closeSecond)),
    );
    expect(registry.get("s1")).toBe(second);

    const closeFirst = vi.fn().mockResolvedValue(undefined);
    const killFirst = vi.fn();
    const late = {
      ...fakeEntry("slot-mcp", "s1", closeFirst),
      stdioTransport: fakeStdio(null, killFirst),
    };
    resolveFirst(late);
    await expect(first).rejects.toThrow("superseded while connecting");
    await terminated;
    // No row for the superseded window: the pending terminate's await
    // rejected before it held an entry, and the late child was torn down
    // without the crash path.
    expect(rows).toEqual([]);

    // The late child is dead; the successor is untouched and still the seated connect.
    expect(late.state).toBe("closing");
    expect(killFirst).toHaveBeenCalledTimes(1);
    expect(closeFirst).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBe(second);
    const third = await registry.acquire("s1", () =>
      Promise.reject(new Error("must reuse, not reconnect")),
    );
    expect(third).toBe(second);
    expect(closeSecond).toHaveBeenCalledTimes(0);

    await registry.closeAll("test_cleanup");
    expect(closeSecond).toHaveBeenCalledTimes(1);
    expect(rows.map((row) => row.eventType)).toEqual([AuditEventType.MCP_TERMINATE]);
  });

  it("control: a connect that resolves into the empty slot a terminate freed publishes, and the pending terminate closes it with its row", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    let resolveFirst: (entry: McpConnectionEntry) => void = () => undefined;
    const first = registry.acquire(
      "s1",
      () => new Promise<McpConnectionEntry>((resolve) => (resolveFirst = resolve)),
    );
    const terminated = registry.terminate("s1", "secret_revoked");
    const closeFirst = vi.fn().mockResolvedValue(undefined);
    resolveFirst(fakeEntry("slot-mcp", "s1", closeFirst));
    const entry = await first;
    await terminated;

    expect(entry.state).toBe("closing");
    expect(closeFirst).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBeUndefined();
    expect(rows.map((row) => row.eventType)).toEqual([AuditEventType.MCP_TERMINATE]);
    expect(rows[0]?.detail).toMatchObject({ server: "slot-mcp", reason: "secret_revoked" });
  });

  it("a terminateStdio whose child another terminate ends first leaves the successor in its slot alone", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const closeFirst = vi.fn().mockResolvedValue(undefined);
    await registry.acquire("s1", () => Promise.resolve(fakeEntry("slot-mcp", "s1", closeFirst)));

    const ending = registry.terminateStdio("s1", "pq_key_exchange_enabled");
    const terminated = registry.terminate("s1", "config_changed");
    const closeSecond = vi.fn().mockResolvedValue(undefined);
    const second = await registry.acquire("s1", () =>
      Promise.resolve<McpConnectionEntry>({
        ...fakeEntry("slot-mcp", "s1", closeSecond),
        transportKind: "http",
      }),
    );
    await ending;
    await terminated;

    expect(registry.get("s1")).toBe(second);
    expect(closeFirst).toHaveBeenCalledTimes(1);
    expect(closeSecond).toHaveBeenCalledTimes(0);
    expect(rows.map((row) => row.detail?.["reason"])).toEqual(["config_changed"]);
  });

  it("a terminate whose audit write throws still closes the child, frees the slot and surfaces the error", async () => {
    let seenAtWrite: McpConnectionEntry | undefined;
    const logger = {
      log: vi.fn(() => {
        seenAtWrite = registry.get("s1");
        throw unwrittenRow();
      }),
    } as unknown as AuditLogger;
    const registry = new McpConnectionRegistry(logger);
    const close = vi.fn().mockResolvedValue(undefined);
    const entry = await registry.acquire("s1", () =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", close)),
    );

    await expectUnwritten(() => registry.terminate("s1", "secret_revoked"));

    expect(logger.log).toHaveBeenCalledTimes(1);
    expect(seenAtWrite).toBe(entry);
    expect(close).toHaveBeenCalledTimes(1);
    expect(entry.state).toBe("closing");
    expect(registry.get("s1")).toBeUndefined();
    const again = await registry.acquire("s1", () =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", vi.fn().mockResolvedValue(undefined))),
    );
    expect(again).not.toBe(entry);
  });

  it("a connect that resolves after closeAll cleared the map and a later acquire seated a successor leaves the successor alone (the catch's second beneficiary)", async () => {
    const registry = new McpConnectionRegistry(null);
    let resolveFirst: (entry: McpConnectionEntry) => void = () => undefined;
    const first = registry.acquire(
      "s1",
      () => new Promise<McpConnectionEntry>((resolve) => (resolveFirst = resolve)),
    );
    await registry.closeAll("vault_lock");
    const closeSecond = vi.fn().mockResolvedValue(undefined);
    const second = await registry.acquire("s1", () =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", closeSecond)),
    );
    const closeFirst = vi.fn().mockResolvedValue(undefined);
    resolveFirst(fakeEntry("slot-mcp", "s1", closeFirst));
    await expect(first).rejects.toThrow("vault session ended while connecting");

    expect(closeFirst).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBe(second);
    const third = await registry.acquire("s1", () =>
      Promise.reject(new Error("must reuse, not reconnect")),
    );
    expect(third).toBe(second);
    expect(closeSecond).toHaveBeenCalledTimes(0);

    await registry.closeAll("test_cleanup");
    expect(closeSecond).toHaveBeenCalledTimes(1);
  });
});

// An ending that means one connection names it: by secret id it takes whatever holds the slot.
describe("McpConnectionRegistry — an ending by entry ends that entry alone", () => {
  const entryOf = (close = vi.fn().mockResolvedValue(undefined)): McpConnectionEntry =>
    fakeEntry("slot-mcp", "s1", close);

  it("the entry in its slot is ended with its row, under the principal that drove it, and the slot is free", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const close = vi.fn().mockResolvedValue(undefined);
    const entry = await registry.acquire("s1", () => Promise.resolve(entryOf(close)));

    await registry.endEntry(entry, "credential_rotated", { principal_id: "alice" });

    expect(entry.state).toBe("closing");
    expect(close).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBeUndefined();
    expect(rows).toMatchObject([
      {
        eventType: AuditEventType.MCP_TERMINATE,
        principalId: "alice",
        detail: { server: "slot-mcp", reason: "credential_rotated" },
      },
    ]);
    const next = entryOf();
    expect(await registry.acquire("s1", () => Promise.resolve(next))).toBe(next);
  });

  it("a successor seated while a terminate still holds the older entry survives that entry's ending, which writes no row", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const closeFirst = vi.fn().mockResolvedValue(undefined);
    const first = await registry.acquire("s1", () => Promise.resolve(entryOf(closeFirst)));
    const closeSecond = vi.fn().mockResolvedValue(undefined);

    const terminated = registry.terminate("s1", "secret_revoked");
    const seated = registry.acquire("s1", () => Promise.resolve(entryOf(closeSecond)));
    expect(registry.get("s1")).toBe(first);
    const ended = registry.endEntry(first, "credential_rotated");
    const second = await seated;
    await Promise.all([terminated, ended]);

    expect(registry.get("s1")).toBe(second);
    expect(closeFirst).toHaveBeenCalledTimes(1);
    expect(closeSecond).toHaveBeenCalledTimes(0);
    expect(rows.map((row) => row.detail?.["reason"])).toStrictEqual(["secret_revoked"]);
  });

  it("an entry that has ended already is left alone, and so is what holds its slot", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const closeFirst = vi.fn().mockResolvedValue(undefined);
    const first = await registry.acquire("s1", () => Promise.resolve(entryOf(closeFirst)));
    await registry.endEntry(first, "credential_rotated");
    const second = await registry.acquire("s1", () => Promise.resolve(entryOf()));

    await registry.endEntry(first, "config_changed");

    expect(registry.get("s1")).toBe(second);
    expect(closeFirst).toHaveBeenCalledTimes(1);
    expect(rows.map((row) => row.detail?.["reason"])).toStrictEqual(["credential_rotated"]);
  });
});

// `current` is a use's question to the store: does it still hold what the use read?
describe("McpConnectionRegistry — a use held against the store where it takes its seat", () => {
  const entryOf = (close = vi.fn().mockResolvedValue(undefined), kill = vi.fn()) => ({
    ...fakeEntry("slot-mcp", "s1", close),
    stdioTransport: fakeStdio(null, kill),
  });

  /** A connect begun under `current` that publishes what `publish` is handed. */
  function beginConnect(registry: McpConnectionRegistry, current?: () => boolean) {
    let publish: (entry: McpConnectionEntry) => void = () => undefined;
    const connecting = registry.acquire(
      "s1",
      () => new Promise<McpConnectionEntry>((resolve) => (publish = resolve)),
      current,
    );
    connecting.catch(() => undefined);
    return { connecting, publish: (entry: McpConnectionEntry) => publish(entry) };
  }

  it("is asked ahead of a seat and at the publish, and ahead of a join alone", async () => {
    const registry = new McpConnectionRegistry(null);
    const steps: string[] = [];
    const asked = (who: string) => () => {
      steps.push(who);
      return true;
    };
    const entry = entryOf();

    await registry.acquire(
      "s1",
      () => {
        steps.push("connect");
        return Promise.resolve(entry);
      },
      asked("seating"),
    );
    expect(
      await registry.acquire("s1", () => Promise.reject(new Error("join")), asked("joining")),
    ).toBe(entry);

    expect(steps).toStrictEqual(["seating", "connect", "seating", "joining"]);
  });

  it("no longer current ahead of its seat: it connects nothing and leaves the slot free", async () => {
    const registry = new McpConnectionRegistry(null);
    const factory = vi.fn(() => Promise.resolve(entryOf()));

    await expect(registry.acquire("s1", factory, () => false)).rejects.toBeInstanceOf(
      OlderStateSignal,
    );

    expect(factory).toHaveBeenCalledTimes(0);
    await registry.acquire("s1", factory, () => true);
    expect(factory).toHaveBeenCalledTimes(1);
  });

  it("no longer current ahead of a join: the connection stays as it is, its idle clock unmoved", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const entry = await registry.acquire("s1", () => Promise.resolve(entryOf()));
    entry.lastUsedAt = 1;

    await expect(
      registry.acquire(
        "s1",
        () => Promise.resolve(entryOf()),
        () => false,
      ),
    ).rejects.toBeInstanceOf(OlderStateSignal);

    expect(registry.get("s1")).toBe(entry);
    expect(entry.state).toBe("ready");
    expect(entry.lastUsedAt).toBe(1);
    expect(rows).toStrictEqual([]);
  });

  it("no longer current at its publish: what it made is torn down and never published, with no row, and the slot is free", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    let holds = true;
    const { connecting, publish } = beginConnect(registry, () => holds);
    const close = vi.fn().mockResolvedValue(undefined);
    const kill = vi.fn();

    holds = false;
    publish(entryOf(close, kill));

    await expect(connecting).rejects.toBeInstanceOf(OlderStateSignal);
    expect(kill).toHaveBeenCalledTimes(1);
    expect(close).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBeUndefined();
    expect(rows).toStrictEqual([]);
    const next = entryOf();
    expect(await registry.acquire("s1", () => Promise.resolve(next))).toBe(next);
  });

  it("no longer current at its publish, its child dead by then: told as the older side, with no mcp.crash row", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    let holds = true;
    const { connecting, publish } = beginConnect(registry, () => holds);
    const dead = {
      ...fakeEntry("slot-mcp", "s1", vi.fn().mockResolvedValue(undefined)),
      stdioTransport: fakeStdio({ code: 1, signal: null }),
    };

    holds = false;
    publish(dead);

    await expect(connecting).rejects.toBeInstanceOf(OlderStateSignal);
    expect(dead.crashed).toBe(false);
    expect(rows).toStrictEqual([]);
  });

  it("a question that throws at the publish: what was made is torn down, and its error is the connect's", async () => {
    const registry = new McpConnectionRegistry(null);
    const unread = new Error("the store cannot be read");
    let fails = false;
    const { connecting, publish } = beginConnect(registry, () => {
      if (fails) throw unread;
      return true;
    });
    const kill = vi.fn();

    fails = true;
    publish(entryOf(undefined, kill));

    await expect(connecting).rejects.toBe(unread);
    expect(kill).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBeUndefined();
  });

  it("an ending that lands while it connects closes the connect with its own row, and the use and one that joined it are told, not handed it", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const began = beginConnect(registry, () => true);
    const joined = registry.acquire(
      "s1",
      () => Promise.reject(new Error("must join")),
      () => true,
    );
    joined.catch(() => undefined);
    const close = vi.fn().mockResolvedValue(undefined);

    const terminated = registry.terminate("s1", "use_denied");
    began.publish(entryOf(close));

    await expect(began.connecting).rejects.toBeInstanceOf(OlderStateSignal);
    await expect(joined).rejects.toBeInstanceOf(OlderStateSignal);
    await terminated;
    expect(close).toHaveBeenCalledTimes(1);
    expect(rows.map((row) => row.detail?.["reason"])).toStrictEqual(["use_denied"]);
  });

  it("the ending of a write that made the use the older side writes its row for the connect all the same", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    let holds = true;
    const { connecting, publish } = beginConnect(registry, () => holds);

    holds = false;
    const terminated = registry.terminate("s1", "config_changed");
    publish(entryOf());

    await expect(connecting).rejects.toBeInstanceOf(OlderStateSignal);
    await terminated;
    expect(rows.map((row) => row.detail?.["reason"])).toStrictEqual(["config_changed"]);
  });

  it("a connect an ending cut that then fails, or finds its successor seated, tells the use the same", async () => {
    const registry = new McpConnectionRegistry(null);
    let reject: (err: Error) => void = () => undefined;
    const failing = registry.acquire(
      "s1",
      () => new Promise<McpConnectionEntry>((_, fail) => (reject = fail)),
      () => true,
    );
    failing.catch(() => undefined);
    const terminated = registry.terminate("s1", "config_changed");
    const late = beginConnect(registry, () => true);
    const terminatedToo = registry.terminate("s1", "config_changed");
    const successor = entryOf();
    await registry.acquire("s1", () => Promise.resolve(successor));

    reject(new Error("initialize timed out"));
    late.publish(entryOf());

    await expect(failing).rejects.toBeInstanceOf(OlderStateSignal);
    await expect(late.connecting).rejects.toBeInstanceOf(OlderStateSignal);
    await Promise.all([terminated, terminatedToo]);
    expect(registry.get("s1")).toBe(successor);
  });

  it("a connect that fails with no ending keeps its own error", async () => {
    const registry = new McpConnectionRegistry(null);

    await expect(
      registry.acquire(
        "s1",
        () => Promise.reject(new Error("spawn failed")),
        () => true,
      ),
    ).rejects.toThrow("spawn failed");
  });

  it.each<{ way: string; end: (registry: McpConnectionRegistry) => unknown }>([
    { way: "whose use was the older side", end: () => undefined },
    {
      way: "superseded by another",
      end: async (registry) => {
        void registry.terminate("s1", "config_changed");
        await registry.acquire("s1", () => Promise.resolve(entryOf()));
      },
    },
  ])(
    "a caller that hands in no question never meets the signal: one that joined a connect $way is refused MCP_CONNECT_FAILED, the server's name outside text",
    async ({ way, end }) => {
      const registry = new McpConnectionRegistry(null);
      let holds = true;
      const { connecting, publish } = beginConnect(registry, () => holds);
      const joined = registry.acquire("s1", () => Promise.reject(new Error("must join")));
      joined.catch(() => undefined);

      holds = way !== "whose use was the older side";
      await end(registry);
      publish({ ...entryOf(), redact: "slot" });

      await expect(connecting).rejects.toBeInstanceOf(OlderStateSignal);
      const err = await expectVaultError(() => joined, ErrorCode.MCP_CONNECT_FAILED);
      expect(err.message).toBe(
        "Failed to connect to MCP server '[REDACTED]-mcp': superseded while connecting",
      );
    },
  );

  it("a session's end in the turn the connect publishes is no ending of it: the use gets the connection that is being closed, as before", async () => {
    const registry = new McpConnectionRegistry(null);
    const entry = entryOf();
    Object.defineProperty(entry.client, "onclose", {
      set: () => queueMicrotask(() => void registry.closeAll("vault_lock")),
    });

    expect(
      await registry.acquire(
        "s1",
        () => Promise.resolve(entry),
        () => true,
      ),
    ).toBe(entry);
    expect(entry.state).toBe("closing");
  });
});

// The transport assigns `exitInfo` before its close hook fires, and the SDK
// runs the client hook nobody had installed yet: a child that exits between
// the handshake and the publish leaves an exit record and a dead client.
describe("McpConnectionRegistry — a child already dead at publish takes the crash path", () => {
  it("the connect rejects MCP_SERVER_CRASHED with the forensics, one mcp.crash row is written, nothing is published, and the next acquire connects fresh", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const closeDead = vi.fn().mockResolvedValue(undefined);
    const dead = {
      ...fakeEntry("slot-mcp", "s1", closeDead),
      stdioTransport: fakeStdio({ code: 1, signal: null }),
    };
    const err = await expectVaultError(
      () => registry.acquire("s1", () => Promise.resolve(dead)),
      ErrorCode.MCP_SERVER_CRASHED,
    );
    expect(err.details).toEqual({ server: "slot-mcp", exit_code: 1, signal: null });
    expect(dead.crashed).toBe(true);
    expect(registry.get("s1")).toBeUndefined();
    expect(rows.map((row) => row.eventType)).toEqual([AuditEventType.MCP_CRASH]);
    expect(rows[0]).toMatchObject({
      secretId: "s1",
      success: false,
      detail: { server: "slot-mcp", transport: "stdio", exit_code: 1, signal: null },
    });

    const factory = vi.fn(() =>
      Promise.resolve(fakeEntry("slot-mcp", "s1", vi.fn().mockResolvedValue(undefined))),
    );
    const fresh = await registry.acquire("s1", factory);
    expect(factory).toHaveBeenCalledTimes(1);
    expect(registry.get("s1")).toBe(fresh);

    await registry.closeAll("test_cleanup");
  });

  // The crash row's uptime is the child's
  // age at the close, read on a fake clock.
  it("the mcp.crash row's uptime_ms is the time from the spawn to the close", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(1_000_000);
      const { logger, rows } = recordingLogger();
      const registry = new McpConnectionRegistry(logger);
      const dead = {
        ...fakeEntry("slot-mcp", "s1", vi.fn().mockResolvedValue(undefined)),
        stdioTransport: fakeStdio({ code: 1, signal: null }),
        spawnedAt: 1_000_000 - 4_321,
      };

      await expectVaultError(
        () => registry.acquire("s1", () => Promise.resolve(dead)),
        ErrorCode.MCP_SERVER_CRASHED,
      );

      expect(rows.map((row) => row.eventType)).toEqual([AuditEventType.MCP_CRASH]);
      expect(rows[0]?.detail?.uptime_ms).toBe(4_321);
    } finally {
      vi.useRealTimers();
    }
  });
});

// The seal path's per-entry teardown, pinned on fake entries: `killAllSync`
// cannot await, so each live entry is marked closing, its child killed, its
// client's close swallowed and its resources disposed — once each — and both
// tables are empty afterwards. The same idiom `connect`'s generation and
// superseded branches take (`killEntrySync`).
describe("McpConnectionRegistry — killAllSync tears every live entry down synchronously", () => {
  function expectTornDown(
    entry: McpConnectionEntry,
    kill: () => void,
    close: () => Promise<void>,
    dispose: () => void,
  ): void {
    expect(entry.state).toBe("closing");
    expect(kill).toHaveBeenCalledTimes(1);
    expect(close).toHaveBeenCalledTimes(1);
    expect(dispose).toHaveBeenCalledTimes(1);
  }

  it("each live entry is closing, killed once, closed once and disposed once — both maps are empty and no row", async () => {
    const { logger, rows } = recordingLogger();
    const registry = new McpConnectionRegistry(logger);
    const closeA = vi.fn().mockResolvedValue(undefined);
    const killA = vi.fn();
    const disposeA = vi.fn();
    const a = {
      ...fakeEntry("slot-mcp", "s1", closeA),
      stdioTransport: fakeStdio(null, killA),
      dispose: disposeA,
    };
    const closeB = vi.fn().mockRejectedValue(new Error("already gone"));
    const killB = vi.fn();
    const disposeB = vi.fn();
    const b = {
      ...fakeEntry("slot-mcp", "s2", closeB),
      stdioTransport: fakeStdio(null, killB),
      dispose: disposeB,
    };
    expect(await registry.acquire("s1", () => Promise.resolve(a))).toBe(a);
    expect(await registry.acquire("s2", () => Promise.resolve(b))).toBe(b);

    registry.killAllSync();

    expectTornDown(a, killA, closeA, disposeA);
    expectTornDown(b, killB, closeB, disposeB);
    expect(registry.get("s1")).toBeUndefined();
    expect(registry.get("s2")).toBeUndefined();
    expect((registry as unknown as { connections: Map<string, unknown> }).connections.size).toBe(0);
    expect(rows).toEqual([]);
  });

  it("a close that rejects is swallowed: a plain rejecting close, not a spy, reaches no unhandledRejection listener and is called once", async () => {
    const registry = new McpConnectionRegistry(null);
    let closeCalls = 0;
    const close = (): Promise<void> => {
      closeCalls += 1;
      return Promise.reject(new Error("already gone"));
    };
    const entry = { ...fakeEntry("slot-mcp", "s1", close), stdioTransport: fakeStdio(null) };
    expect(await registry.acquire("s1", () => Promise.resolve(entry))).toBe(entry);

    // A spy's promise is always handled (tinyspy attaches its own settlement
    // handlers), so only a plain function can show the swallow in
    // killEntrySync's catch — Node emits unhandledRejection after the
    // microtask queue drains.
    const watched = watchUnhandled();
    try {
      registry.killAllSync();
      await new Promise((resolve) => setImmediate(resolve));
      expect(watched.rejections).toEqual([]);
      expect(watched.exceptions).toEqual([]);
    } finally {
      watched.stop();
    }

    expect(closeCalls).toBe(1);
    expect(entry.state).toBe("closing");
    expect(registry.get("s1")).toBeUndefined();
  });
});
