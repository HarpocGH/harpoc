import { beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { DbConnectOptions, DbEngineAdapter, DbSqlEngine } from "./db-adapters.js";
import { defaultDbAdapters } from "./db-adapters.js";
import { createPinnedLookup } from "./http-injector.js";

// Driver mocks capture the connection config the adapters assemble; no real
// connection is made. node:net is mocked so the pg and mysql2 stream factories
// can be invoked and their dial targets asserted.
const pgClientConfigs: unknown[] = [];
vi.mock("pg", () => ({
  default: {
    Client: class {
      constructor(cfg: unknown) {
        pgClientConfigs.push(cfg);
      }
      connect(): Promise<void> {
        return Promise.resolve();
      }
    },
  },
}));

const mysqlConfigs: unknown[] = [];
vi.mock("mysql2/promise", () => ({
  createConnection: vi.fn((cfg: unknown) => {
    mysqlConfigs.push(cfg);
    return Promise.resolve({ query: vi.fn(), end: vi.fn() });
  }),
}));

const netConnectCalls: unknown[][] = [];
const socketConnectCalls: unknown[][] = [];
const setNoDelay = vi.fn();
vi.mock("node:net", () => ({
  createConnection: vi.fn((...args: unknown[]) => {
    netConnectCalls.push(args);
    return { setNoDelay };
  }),
  Socket: class {
    connect(...args: unknown[]): this {
      socketConnectCalls.push(args);
      return this;
    }
  },
}));

const LOOKUP = createPinnedLookup(new Map([["localhost", ["::1", "127.0.0.1"]]]));

interface PgConfig {
  host: string;
  ssl: false | { rejectUnauthorized: boolean; ca?: string; servername?: string };
  stream?: () => { connect: (port: number, host: string) => unknown };
}

interface MysqlConfig {
  host: string;
  ssl?: { rejectUnauthorized: boolean; ca?: string; verifyIdentity?: boolean };
  allowPublicKeyRetrieval?: boolean;
  stream?: () => { setNoDelay: (v: boolean) => void };
}

function opts(overrides: Partial<DbConnectOptions> = {}): DbConnectOptions {
  return {
    host: "db.example.com",
    port: 5432,
    address: "203.0.113.7",
    user: "u",
    password: "p",
    database: "app",
    tls: {},
    pqKeyExchange: false,
    timeoutMs: 1000,
    lookup: LOOKUP,
    ...overrides,
  };
}

function adapterFor(engine: DbSqlEngine): DbEngineAdapter {
  const adapter = defaultDbAdapters()[engine];
  if (!adapter) throw new Error(`no default adapter for ${engine}`);
  return adapter;
}

beforeEach(() => {
  pgClientConfigs.length = 0;
  mysqlConfigs.length = 0;
  netConnectCalls.length = 0;
  socketConnectCalls.length = 0;
  setNoDelay.mockClear();
});

describe("DbConnectOptions", () => {
  it("by its type a connection is not opened without the requirement's member", () => {
    const unsaid: Omit<DbConnectOptions, "pqKeyExchange"> = opts();
    const refusedByType = [
      // @ts-expect-error the member is required
      () => adapterFor("postgresql").connect(unsaid),
    ];
    expect(refusedByType).toHaveLength(1);
  });
});

describe("PostgresAdapter connection config", () => {
  it("dials the pinned address and verifies TLS against the logical hostname", async () => {
    const adapter = adapterFor("postgresql");
    await adapter.connect(opts());
    const cfg = pgClientConfigs[0] as PgConfig;
    expect(cfg.host).toBe("203.0.113.7");
    expect(cfg.ssl).toMatchObject({ rejectUnauthorized: true, servername: "db.example.com" });
  });

  it("sets no servername when the target was not pinned (literal IP)", async () => {
    const adapter = adapterFor("postgresql");
    await adapter.connect(opts({ host: "8.8.8.8", address: "8.8.8.8" }));
    const cfg = pgClientConfigs[0] as PgConfig;
    expect(cfg.host).toBe("8.8.8.8");
    expect(cfg.ssl).not.toBe(false);
    expect(cfg.ssl).not.toHaveProperty("servername");
  });

  it("still dials the pinned address with TLS disabled", async () => {
    const adapter = adapterFor("postgresql");
    await adapter.connect(opts({ tls: false }));
    const cfg = pgClientConfigs[0] as PgConfig;
    expect(cfg.host).toBe("203.0.113.7");
    expect(cfg.ssl).toBe(false);
  });

  it("hands pg a stream whose connect dials through the handed lookup, for the name localhost and an address alike, with TLS and without", async () => {
    for (const [address, tls] of [
      ["localhost", {}],
      ["localhost", false],
      ["203.0.113.7", {}],
    ] as const) {
      pgClientConfigs.length = 0;
      socketConnectCalls.length = 0;
      await adapterFor("postgresql").connect(opts({ host: address, address, tls }));
      const cfg = pgClientConfigs[0] as PgConfig;
      expect(cfg.host).toBe(address);
      expect(typeof cfg.stream).toBe("function");

      (cfg.stream as () => { connect: (port: number, host: string) => unknown })().connect(
        5432,
        address,
      );
      expect(socketConnectCalls).toEqual([[{ port: 5432, host: address, lookup: LOOKUP }]]);
    }
  });

  it("a signal aborted while pg loads: VAULT_LOCKED, no client built", async () => {
    const controller = new AbortController();
    const suiteModule = await import("pg");
    vi.doMock("pg", () => {
      controller.abort();
      return suiteModule;
    });
    try {
      await expectVaultError(
        () => adapterFor("postgresql").connect(opts({ signal: controller.signal })),
        ErrorCode.VAULT_LOCKED,
      );
      expect(pgClientConfigs.length).toBe(0);
    } finally {
      vi.doMock("pg", () => suiteModule);
    }
  });

  it("a live signal connects as before", async () => {
    await adapterFor("postgresql").connect(opts({ signal: new AbortController().signal }));
    expect(pgClientConfigs.length).toBe(1);
  });
});

describe("MysqlAdapter connection config", () => {
  it("keeps the logical hostname for TLS and dials the pin via the stream factory", async () => {
    const adapter = adapterFor("mysql");
    await adapter.connect(opts({ port: 3306 }));
    const cfg = mysqlConfigs[0] as MysqlConfig;
    expect(cfg.host).toBe("db.example.com");
    expect(cfg.ssl).toMatchObject({ rejectUnauthorized: true, verifyIdentity: true });
    expect(typeof cfg.stream).toBe("function");

    (cfg.stream as () => unknown)();
    expect(netConnectCalls[0]).toEqual([{ port: 3306, host: "203.0.113.7", lookup: LOOKUP }]);
    expect(setNoDelay).toHaveBeenCalledWith(true);
  });

  // An IP-literal target used to skip both the stream factory and
  // `verifyIdentity` — and without the latter mysql2 replaces
  // checkServerIdentity with a no-op, so the certificate name was never checked
  // at all. Identity verification is unconditional now, and the socket carries
  // the logical host so Node checks against the actual target.
  it("verifies the certificate identity for a literal-IP target too", async () => {
    const adapter = adapterFor("mysql");
    await adapter.connect(opts({ host: "8.8.8.8", address: "8.8.8.8", port: 3306 }));
    const cfg = mysqlConfigs[0] as MysqlConfig;
    expect(cfg.host).toBe("8.8.8.8");
    expect(cfg.ssl).toMatchObject({ rejectUnauthorized: true, verifyIdentity: true });
    expect(typeof cfg.stream).toBe("function");

    (cfg.stream as () => unknown)();
    expect(netConnectCalls[0]).toEqual([{ port: 3306, host: "8.8.8.8", lookup: LOOKUP }]);
  });

  it("still dials the pinned address with TLS disabled", async () => {
    const adapter = adapterFor("mysql");
    await adapter.connect(opts({ port: 3306, tls: false }));
    const cfg = mysqlConfigs[0] as MysqlConfig;
    expect(cfg.ssl).toBeUndefined();
    expect(typeof cfg.stream).toBe("function");
    (cfg.stream as () => unknown)();
    expect(netConnectCalls[0]).toEqual([{ port: 3306, host: "203.0.113.7", lookup: LOOKUP }]);
  });

  it("lets the driver fetch the server's public key exactly where it hands it no ssl", async () => {
    for (const tls of [false, {}, { ca: "pinned" }] as const) {
      mysqlConfigs.length = 0;
      await adapterFor("mysql").connect(opts({ port: 3306, tls }));
      const cfg = mysqlConfigs[0] as MysqlConfig;
      expect(cfg.allowPublicKeyRetrieval).toBe(cfg.ssl === undefined);
      expect(cfg.ssl === undefined).toBe(tls === false);
    }
  });

  it("dials the name localhost through the handed lookup, with TLS and without", async () => {
    for (const tls of [{}, false] as const) {
      netConnectCalls.length = 0;
      mysqlConfigs.length = 0;
      await adapterFor("mysql").connect(
        opts({ host: "localhost", address: "localhost", port: 3306, tls }),
      );
      (mysqlConfigs[0] as MysqlConfig).stream?.();
      expect(netConnectCalls).toEqual([[{ port: 3306, host: "localhost", lookup: LOOKUP }]]);
    }
  });

  it("a signal aborted while mysql2 loads: VAULT_LOCKED, no connection created", async () => {
    const controller = new AbortController();
    const suiteModule = await import("mysql2/promise");
    vi.doMock("mysql2/promise", () => {
      controller.abort();
      return suiteModule;
    });
    try {
      await expectVaultError(
        () => adapterFor("mysql").connect(opts({ port: 3306, signal: controller.signal })),
        ErrorCode.VAULT_LOCKED,
      );
      expect(mysqlConfigs.length).toBe(0);
    } finally {
      vi.doMock("mysql2/promise", () => suiteModule);
    }
  });

  it("a live signal connects as before", async () => {
    await adapterFor("mysql").connect(opts({ port: 3306, signal: new AbortController().signal }));
    expect(mysqlConfigs.length).toBe(1);
  });
});
