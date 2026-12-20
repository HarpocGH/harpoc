import { createServer } from "node:net";
import type { Server } from "node:net";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { DatabaseAction } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { expectAbsent, expectVaultError, isIpv6BindUnavailable } from "@harpoc/test-utils";
import type { AuditLogger, AuditLogOptions } from "../audit/audit-logger.js";
import { DatabaseInjector } from "./database-injector.js";
import { MockAdapter, SECRET, action, policy } from "./__fixtures__/database-injector-doubles.js";

/*
 * A refused connect through each real driver: node's text names the address
 * dialled (`connect ECONNREFUSED <address>:<port>`), and mongodb joins one
 * such text per answer. The stand-in validator answers the name `localhost`
 * with the row's answers and any other name with its first, so the rows dial
 * a closed loopback port through the injector's own pin.
 */

const judged = vi.hoisted(() => ({ answers: [] as string[] }));

vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return {
    ...actual,
    validateHostPort: vi.fn((host: string, port: number) =>
      Promise.resolve(
        host === "localhost"
          ? { host, port, resolvedAddress: host, resolvedAddresses: judged.answers }
          : { host, port, resolvedAddress: judged.answers[0] as string },
      ),
    ),
  };
});

// A refused connect on win32 can take about 2 s, as one to an IPv4-mapped address does on the
// development host; mongodb answers at the end of the budget, the other drivers at the refusal.
const BUDGET_MS = process.platform === "win32" ? 5_000 : 1_500;
const ROW_TIMEOUT_MS = 10_000;
const OVERLAY_ADDRESS = "100.64.0.7";

type Engine = "postgresql" | "mysql" | "redis" | "mongodb";

let closedPort = 0;
let ipv6 = false;

function listening(options: { port: number; host: string; ipv6Only?: boolean }): Promise<Server> {
  const server = createServer();
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(options, () => resolve(server));
  });
}

function closing(server: Server): Promise<number> {
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return new Promise((resolve) => server.close(() => resolve(port)));
}

beforeAll(async () => {
  try {
    await closing(await listening({ port: 0, host: "::1" }));
    ipv6 = true;
  } catch (err) {
    if (!isIpv6BindUnavailable(err)) throw err;
  }
  closedPort = await closing(
    await listening(
      ipv6 ? { port: 0, host: "::", ipv6Only: false } : { port: 0, host: "127.0.0.1" },
    ),
  );
});

function engineAction(engine: Engine, host: string): DatabaseAction {
  const base = { type: "database", engine, host, port: closedPort, timeout_ms: BUDGET_MS } as const;
  if (engine === "postgresql" || engine === "mysql") {
    return { ...base, database: "app", query: "SELECT 1" };
  }
  if (engine === "redis") return { ...base, database: "0", command: ["PING"] };
  return { ...base, database: "app", command: { ping: 1 } };
}

const ROWS: [Engine, string, string, string[]][] = (
  ["postgresql", "mysql", "redis", "mongodb"] as const
).flatMap((engine) => [
  [engine, "a name the lookup answered with 127.0.0.1", "db.answered.test", ["127.0.0.1"]],
  [engine, "localhost answered ::1 alone", "localhost", ["::1"]],
  [engine, "localhost answered ::ffff:127.0.0.1 alone", "localhost", ["::ffff:127.0.0.1"]],
]);
ROWS.push(["mongodb", "localhost answered ::1 and 127.0.0.1", "localhost", ["::1", "127.0.0.1"]]);

describe("a refused connect's text names no address the lookup answered", () => {
  it.for(ROWS)(
    "%s, %s: the driver's text keeps connect ECONNREFUSED and the port, each answer redacted, its code and its one failed row (an IPv6 row skips where the host cannot bind ::1)",
    { timeout: ROW_TIMEOUT_MS },
    async ([engine, , host, answers], ctx) => {
      if (!ipv6 && answers.some((answer) => answer.includes(":"))) {
        return ctx.skip("the host cannot bind ::1");
      }
      judged.answers = answers;
      const sent = engineAction(engine, host);
      const log = vi.fn<(options: AuditLogOptions) => void>();
      const inj = new DatabaseInjector({ log } as unknown as AuditLogger);
      const sql = engine === "postgresql" || engine === "mysql";
      const code = sql ? ErrorCode.DB_CONNECTION_FAILED : ErrorCode.DB_QUERY_FAILED;

      const err = await expectVaultError(
        () =>
          inj.executeWithSecret(
            sent,
            SECRET,
            policy({ host_allowlist: [`${host}:${String(closedPort)}`] }),
            undefined,
          ),
        code,
      );

      for (const answer of answers) expectAbsent(err.message, answer, "the connect text");
      const refused = `connect ECONNREFUSED [REDACTED]:${String(closedPort)}`;
      expect(err.message).toBe(
        `${sql ? "Database connection failed" : "Database query failed"}: ${answers.map(() => refused).join(", ")}`,
      );
      expect(log.mock.calls.map(([row]) => [row.success, row.detail])).toEqual([
        [
          false,
          {
            context: "database",
            engine,
            database: sent.database,
            host,
            port: closedPort,
            error: code,
          },
        ],
      ]);
    },
  );

  it("control: an address literal the caller sent was answered by no lookup, and the text keeps it as sent", async () => {
    judged.answers = ["127.0.0.1"];
    const inj = new DatabaseInjector(null);

    const err = await expectVaultError(
      () =>
        inj.executeWithSecret(
          engineAction("postgresql", "127.0.0.1"),
          SECRET,
          policy({ host_allowlist: [`127.0.0.1:${String(closedPort)}`] }),
          undefined,
        ),
      ErrorCode.DB_CONNECTION_FAILED,
    );

    expect(err.message).toBe(
      `Database connection failed: connect ECONNREFUSED 127.0.0.1:${String(closedPort)}`,
    );
  });
});

describe("a failed query's text names no address the lookup answered", () => {
  it("a query that fails after the connect with a text naming the dialled address: DB_QUERY_FAILED, the answer redacted", async () => {
    judged.answers = [OVERLAY_ADDRESS];
    const mock = new MockAdapter({
      queryError: new Error(`server at ${OVERLAY_ADDRESS}:5432 closed the connection`),
    });
    const inj = new DatabaseInjector(null, { postgresql: mock });

    const err = await expectVaultError(
      () =>
        inj.executeWithSecret(
          action({ host: "db.answered.test" }),
          SECRET,
          policy({ host_allowlist: ["db.answered.test:5432"] }),
          undefined,
        ),
      ErrorCode.DB_QUERY_FAILED,
    );

    expectAbsent(err.message, OVERLAY_ADDRESS, "the query text");
    expect(err.message).toBe(
      "Database query failed: server at [REDACTED]:5432 closed the connection",
    );
    expect(mock.lastConnect?.address).toBe(OVERLAY_ADDRESS);
  });
});
