import { describe, expect, it, vi } from "vitest";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectVaultError, watchUnhandled } from "@harpoc/test-utils";
import type { AuditLogger } from "../audit/audit-logger.js";
import { unwrittenRow } from "../audit/unwritten-row.js";
import { expectUnwritten } from "../__fixtures__/unwritten-row.js";
import type { McpConnectionEntry } from "./mcp-registry.js";
import { McpConnectionRegistry } from "./mcp-registry.js";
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
