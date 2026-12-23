import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DatabaseInjector } from "./database-injector.js";
import { action, policy } from "./__fixtures__/database-injector-doubles.js";
import type { MysqlFullAuthServer } from "./__fixtures__/mysql-full-auth-server.js";
import { startMysqlFullAuthServer } from "./__fixtures__/mysql-full-auth-server.js";

const DB_PASSWORD = "full-auth-row-password";

describe("mysql without TLS against a server that asks for full authentication", () => {
  let server: MysqlFullAuthServer;

  beforeAll(async () => {
    server = await startMysqlFullAuthServer(DB_PASSWORD);
  });

  afterAll(async () => {
    await server.close();
  });

  it("tls_mode disable: the driver asks for the server's public key, logs in with the password under it and runs the query", async () => {
    const target = `127.0.0.1:${String(server.port)}`;
    const result = await new DatabaseInjector(null).executeWithSecret(
      action({ engine: "mysql", host: target, timeout_ms: 5_000 }),
      new Uint8Array(Buffer.from(`dbuser:${DB_PASSWORD}`)),
      policy({ host_allowlist: [target] }),
      { database: { tls_mode: "disable" } },
    );

    expect(result).toEqual({ type: "database", row_count: 0, rows: [], fields: [] });
    expect(server.keyRequests).toBe(1);
    expect(server.passwords).toEqual([true]);
    expect(server.statements).toEqual(["SELECT 1"]);
  });
});
