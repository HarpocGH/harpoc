import dns from "node:dns";
import { createServer } from "node:net";
import type { LookupFunction, Server } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { isIpv6BindUnavailable } from "@harpoc/test-utils";
import type { DbConnectOptions, DbTlsOptions } from "./db-adapters.js";
import { defaultDbAdapters, defaultDbCommandAdapters } from "./db-adapters.js";
import { createPinnedLookup } from "./http-injector.js";

/*
 * The four real drivers, through the adapters, dial the name `localhost`
 * through the lookup the injector hands them: a TCP listener on one loopback
 * family takes the connection, the recording lookup is asked, and node's own
 * resolver is not. The listener closes every connection it takes, so each
 * driver fails after its dial; the row reads only where it dialled.
 */

const DB_PASSWORD = "lookup-row-password";
const JUDGED = ["::1", "127.0.0.1"];
const BUDGET_MS = 1_500;

type Family = "127.0.0.1" | "::1";
type Engine = "postgresql" | "mysql" | "redis" | "mongodb";

interface Listener {
  server: Server;
  port: number;
  accepted: string[];
}

const listeners = new Map<Family, Listener>();
let systemLookup: MockInstance;

function listenOn(host: Family): Promise<Listener> {
  const accepted: string[] = [];
  const server = createServer((socket) => {
    accepted.push(socket.localAddress ?? "");
    socket.destroy();
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => {
      const address = server.address();
      resolve({
        server,
        port: typeof address === "object" && address ? address.port : 0,
        accepted,
      });
    });
  });
}

beforeAll(async () => {
  listeners.set("127.0.0.1", await listenOn("127.0.0.1"));
  try {
    listeners.set("::1", await listenOn("::1"));
  } catch (err) {
    if (!isIpv6BindUnavailable(err)) throw err;
  }
});

afterAll(async () => {
  await Promise.all(
    [...listeners.values()].map(
      ({ server }) => new Promise<void>((resolve) => server.close(() => resolve())),
    ),
  );
});

beforeEach(() => {
  for (const { accepted } of listeners.values()) accepted.length = 0;
  systemLookup?.mockRestore();
  systemLookup = vi.spyOn(dns, "lookup");
});

function recording(): { lookup: LookupFunction; asked: string[] } {
  const pinned = createPinnedLookup(new Map([["localhost", JUDGED]]));
  const asked: string[] = [];
  const lookup: LookupFunction = (hostname, options, callback) => {
    asked.push(hostname);
    pinned(hostname, options, callback);
  };
  return { lookup, asked };
}

function options(
  engine: Engine,
  port: number,
  tls: DbTlsOptions,
  lookup: LookupFunction,
): DbConnectOptions {
  return {
    host: "localhost",
    port,
    address: "localhost",
    user: "lookup-row",
    password: DB_PASSWORD,
    database: engine === "redis" ? "0" : "app",
    tls,
    pqKeyExchange: false,
    timeoutMs: BUDGET_MS,
    lookup,
  };
}

/** One use of the engine's real driver through its adapter; the listener's close fails it, and the failure is not this row's subject. */
async function dial(engine: Engine, opts: DbConnectOptions): Promise<void> {
  const settle = (call: Promise<unknown>): Promise<void> =>
    call.then(
      () => undefined,
      () => undefined,
    );
  if (engine === "postgresql" || engine === "mysql") {
    const adapter = defaultDbAdapters()[engine];
    if (adapter === undefined) throw new Error(`no adapter for ${engine}`);
    await settle(adapter.connect(opts).then((connection) => connection.end()));
    return;
  }
  const adapter = defaultDbCommandAdapters()[engine];
  if (adapter === undefined) throw new Error(`no adapter for ${engine}`);
  await settle(adapter.execute(opts, engine === "redis" ? ["PING"] : { ping: 1 }));
}

const ROWS: [Engine, Family, string, DbTlsOptions][] = (
  ["postgresql", "mysql", "redis", "mongodb"] as const
).flatMap((engine) =>
  (["127.0.0.1", "::1"] as const).flatMap((family) => [
    [engine, family, "plain", false] as [Engine, Family, string, DbTlsOptions],
    [engine, family, "TLS", {}] as [Engine, Family, string, DbTlsOptions],
  ]),
);

describe("the real drivers dial the name localhost through the lookup they are handed, never node's resolver", () => {
  it.for(ROWS)(
    "%s reaches a listener on %s alone, %s, the handed lookup asked for localhost and node's resolver not asked (an ::1 row skips where the host cannot bind ::1)",
    async ([engine, family, , tls], ctx) => {
      const listener = listeners.get(family);
      if (listener === undefined) return ctx.skip("the host cannot bind ::1");
      const { lookup, asked } = recording();

      await dial(engine, options(engine, listener.port, tls, lookup));

      expect(listener.accepted.length).toBeGreaterThan(0);
      expect(listener.accepted.every((local) => local.endsWith(family))).toBe(true);
      expect(asked.length).toBeGreaterThan(0);
      expect(asked.every((hostname) => hostname === "localhost")).toBe(true);
      expect(systemLookup).toHaveBeenCalledTimes(0);
    },
  );
});
