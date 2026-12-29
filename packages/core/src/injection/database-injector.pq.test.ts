import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { Socket, createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createSecureContext } from "node:tls";
import { fileURLToPath } from "node:url";
import type { ConnectionConfig, DatabaseAction } from "@harpoc/shared";
import { ErrorCode, VaultError, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError, pqPeerRows } from "@harpoc/test-utils";
import type { PqPeer } from "@harpoc/test-utils";
import { describe, expect, it, vi } from "vitest";
import type { TestContext } from "vitest";
import { makeApiKey, useOutcomes } from "../__fixtures__/engine-seams.js";
import type { AuditLogger, AuditLogOptions } from "../audit/audit-logger.js";
import { VaultEngine } from "../vault-engine.js";
import { MockAdapter, MockCommandAdapter } from "./__fixtures__/database-injector-doubles.js";
import type { DbTlsEngine, DbTlsServer } from "./__fixtures__/db-tls-servers.js";
import { FIXTURE_CERT_PEM, FIXTURE_NAME, startDbTlsServer } from "./__fixtures__/db-tls-servers.js";
import { startFakeMongod } from "./__fixtures__/fake-mongod.js";
import { startMysqlFullAuthServer } from "./__fixtures__/mysql-full-auth-server.js";
import { DatabaseInjector } from "./database-injector.js";
import { defaultDbAdapters, defaultDbCommandAdapters } from "./db-adapters.js";
import type { DbCommandAdapter, DbEngineAdapter } from "./db-adapters.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
// It names 127.0.0.1 beside its hosts, so node takes it where no other identity is asked for.
const OTHER_PAIR = {
  cert: readFileSync(join(CERTS, "second-ca-cert.pem"), "utf8"),
  key: readFileSync(join(CERTS, "second-ca-key.pem"), "utf8"),
};

const HANDLE = "secret://k";
const DB_USER = "dbuser";
const DB_PASSWORD = "dbpass";
const VALUE = new TextEncoder().encode(`${DB_USER}:${DB_PASSWORD}`);
const REFUSED_TEXT = VaultError.pqKeyExchangeRequired("refused").message;

const DRIVER_CODES = [
  ["postgresql", ErrorCode.DB_CONNECTION_FAILED],
  ["mysql", ErrorCode.DB_CONNECTION_FAILED],
  ["redis", ErrorCode.DB_QUERY_FAILED],
  ["mongodb", ErrorCode.DB_QUERY_FAILED],
] as const;

// mongodb reports a failed handshake only when its server selection ends, with the use's budget: a
// row that waits for it takes the whole of it, and needs one handshake's outcome inside it. Five
// rows wait side by side, as many as vitest's default `maxConcurrency` runs at once: a sixth would
// add the whole budget to the file's time.
const MONGODB_BUDGET_MS = 8_000;

type Finish = TestContext["onTestFinished"];

const alert40 = (): Error =>
  Object.assign(new Error("write EPROTO ssl/tls alert handshake failure:SSL alert number 40"), {
    code: "EPROTO",
  });

function action(engine: DbTlsEngine, port: number): DatabaseAction {
  const base = { type: "database" as const, engine, host: "127.0.0.1", port };
  if (engine === "redis") return { ...base, database: "0", command: ["PING"] };
  if (engine === "mongodb") {
    return { ...base, database: "app", command: { ping: 1 }, timeout_ms: MONGODB_BUDGET_MS };
  }
  return { ...base, database: "app", query: "SELECT 1" };
}

/** mongodb's has a mongod behind it that takes `password`, so that a served use ends at once. */
async function startPeer(
  engine: DbTlsEngine,
  peer: PqPeer,
  password = DB_PASSWORD,
): Promise<DbTlsServer> {
  if (engine !== "mongodb") return startDbTlsServer(engine, peer);
  const mongod = await startFakeMongod({ user: DB_USER, password });
  const server = await startDbTlsServer(engine, peer, { behind: mongod.port });
  const { close } = server;
  server.close = async () => {
    await close();
    await mongod.close();
  };
  return server;
}

interface PlainServer {
  port: number;
  /** Logins that reached it in clear. */
  logins(): number;
  close(): Promise<void>;
}

async function startPlain(engine: DbTlsEngine): Promise<PlainServer> {
  if (engine === "mysql") {
    const mysql = await startMysqlFullAuthServer(DB_PASSWORD);
    return { port: mysql.port, logins: () => mysql.passwords.length, close: () => mysql.close() };
  }
  if (engine === "mongodb") {
    const mongod = await startFakeMongod({ user: DB_USER, password: DB_PASSWORD });
    const logins = (): number =>
      mongod.received().filter(({ stage }) => stage === "auth-hello").length;
    return { port: mongod.port, logins, close: () => mongod.close() };
  }
  let logins = 0;
  const server = createServer((socket) => {
    let received = "";
    socket.on("error", () => undefined);
    socket.on("data", (chunk) => {
      received += chunk.toString("latin1");
      if (!received.includes(DB_USER)) return;
      logins += 1;
      socket.destroy();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    logins: () => logins,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const target = ({ port }: { port: number }): string => `127.0.0.1:${port}`;
const pinned = (ca: string, servername = FIXTURE_NAME) => ({
  database: { ca_pem: ca, servername },
});

function executeWith(
  injector: DatabaseInjector,
  engine: DbTlsEngine,
  server: { port: number },
  pqKeyExchange: boolean,
  config: ConnectionConfig = pinned(FIXTURE_CERT_PEM),
): Promise<unknown> {
  return injector.executeWithSecret(
    action(engine, server.port),
    VALUE,
    injectionPolicyInputSchema.parse({
      host_allowlist: [target(server)],
      pq_key_exchange: pqKeyExchange,
    }),
    config,
  );
}

/** A vault of the row's own, since mongodb's rows run side by side. */
async function openVault(db: DbTlsEngine, onTestFinished: Finish) {
  const tempDir = mkdtempSync(join(tmpdir(), "harpoc-db-pq-"));
  const engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  onTestFinished(async () => {
    await engine.destroy();
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  const password = randomBytes(18).toString("base64url");
  await engine.initVault("password");
  await makeApiKey(engine, "k", `${DB_USER}:${password}`);

  return {
    password,
    async use(
      server: DbTlsServer,
      pqKeyExchange: boolean,
      ca = FIXTURE_CERT_PEM,
    ): Promise<unknown> {
      await engine.setInjectionPolicy(HANDLE, {
        host_allowlist: [target(server)],
        pq_key_exchange: pqKeyExchange,
      });
      await engine.setConnectionConfig(HANDLE, pinned(ca));
      return engine.useSecret(HANDLE, action(db, server.port));
    },
    expectOneRow(success: boolean, server: DbTlsServer, fields: object): void {
      const { database, host, port } = action(db, server.port);
      const detail = { context: "database", engine: db, database, host, port, ...fields };
      expect(useOutcomes(engine)).toStrictEqual([{ success, detail }]);
    },
  };
}

for (const [engine, code] of DRIVER_CODES) {
  describe(engine, { concurrent: engine === "mongodb" }, () => {
    describe("DatabaseInjector under pq_key_exchange", () => {
      pqPeerRows({
        start: (peer) => startPeer(engine, peer),
        use: (server) => executeWith(new DatabaseInjector(null), engine, server, true),
        reached: (server) => server.accepted,
        agreed: (server) => server.agreed,
        stop: (server) => server.close(),
      });

      it("a certificate for another name than the stored one keeps the driver's code, nothing accepted", async ({
        onTestFinished,
      }) => {
        const server = await startDbTlsServer(engine, "hybrid-only", { pair: OTHER_PAIR });
        onTestFinished(server.close);
        const config = pinned(OTHER_PAIR.cert, "other.example.com");

        await expectVaultError(
          () => executeWith(new DatabaseInjector(null), engine, server, true, config),
          code,
        );

        expect(server.agreed).toBeGreaterThan(0);
        expect(server.accepted).toBe(0);
      });
    });

    describe("useSecret (database), its secret.use row", () => {
      it("the refusal's text holds no word of the driver, its one failed row the flag", async ({
        onTestFinished,
      }) => {
        const { use, expectOneRow } = await openVault(engine, onTestFinished);
        const server = await startDbTlsServer(engine, "classical-tls13");
        onTestFinished(server.close);

        const refusal = await expectVaultError(
          () => use(server, true),
          ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
        );

        expect(refusal.message).toBe(REFUSED_TEXT);
        expect(server).toMatchObject({ accepted: 0, agreed: 0 });
        expectOneRow(false, server, { error: "PQ_KEY_EXCHANGE_REQUIRED", pq_key_exchange: true });
      });

      it("another certificate keeps the driver's code, the row the flag", async ({
        onTestFinished,
      }) => {
        const { use, expectOneRow } = await openVault(engine, onTestFinished);
        const server = await startDbTlsServer(engine, "hybrid-only");
        onTestFinished(server.close);

        await expectVaultError(() => use(server, true, OTHER_PAIR.cert), code);

        expect(server.agreed).toBeGreaterThan(0);
        expect(server.accepted).toBe(0);
        expectOneRow(false, server, { error: code, pq_key_exchange: true });
      });

      it.for([
        ["with the field", "hybrid-only", true, { pq_key_exchange: true }],
        ["without it, at a server of TLS 1.2 alone", "tls12", false, {}],
      ] as const)(
        "no database row carries tls_version or tls_group, %s",
        async ([, peer, pqKeyExchange, flag], { onTestFinished }) => {
          const { password, use, expectOneRow } = await openVault(engine, onTestFinished);
          const server = await startPeer(engine, peer, password);
          onTestFinished(() => server.close());

          // The stand-ins of the two SQL engines answer no command.
          const answered = engine === "redis" || engine === "mongodb";
          if (answered) expect(await use(server, pqKeyExchange)).toMatchObject({ row_count: 1 });
          else await expectVaultError(() => use(server, pqKeyExchange), code);

          expect(server.accepted).toBeGreaterThan(0);
          const outcome = answered ? { row_count: 1, truncated: false } : { error: code };
          expectOneRow(answered, server, { ...outcome, ...flag });
        },
      );
    });
  });
}

// These watch or replace what the whole process shares, so none runs beside another.
describe.each(DRIVER_CODES)("DatabaseInjector before a dial, %s", (engine, code) => {
  it("on a Node without the groups the use is refused in the audited try: one failed row, nothing dialled", async ({
    onTestFinished,
  }) => {
    const server = await startDbTlsServer(engine, "hybrid-only");
    onTestFinished(server.close);
    const log = vi.fn();
    const connects = vi.spyOn(Socket.prototype, "connect");
    onTestFinished(() => connects.mockRestore());
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });
    onTestFinished(() => void vi.mocked(createSecureContext).mockReset());

    const refusal = await expectVaultError(
      () =>
        executeWith(new DatabaseInjector({ log } as unknown as AuditLogger), engine, server, true),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("node").message);
    expect(log.mock.calls).toMatchObject([
      [{ success: false, detail: { engine, error: "PQ_KEY_EXCHANGE_REQUIRED" } }],
    ]);
    expect(connects).toHaveBeenCalledTimes(0);
  });

  describe("with tls_mode disable", () => {
    async function useWithoutTls(pqKeyExchange: boolean, onTestFinished: Finish) {
      const server = await startPlain(engine);
      onTestFinished(server.close);
      const sql = defaultDbAdapters();
      const command = defaultDbCommandAdapters();
      const adapterCalls = [
        vi.spyOn(sql.postgresql as DbEngineAdapter, "connect"),
        vi.spyOn(sql.mysql as DbEngineAdapter, "connect"),
        vi.spyOn(command.redis as DbCommandAdapter, "execute"),
        vi.spyOn(command.mongodb as DbCommandAdapter, "execute"),
      ];
      const connects = vi.spyOn(Socket.prototype, "connect");
      onTestFinished(() => connects.mockRestore());
      const log = vi.fn();
      const injector = new DatabaseInjector({ log } as unknown as AuditLogger, sql, command);
      const use = executeWith(injector, engine, server, pqKeyExchange, {
        database: { tls_mode: "disable" },
      });
      await use.catch(() => undefined);
      const handed = adapterCalls.reduce((calls, spy) => calls + spy.mock.calls.length, 0);
      const rows = log.mock.calls.map(([row]) => row as AuditLogOptions);
      return { use, logins: server.logins(), handed, dials: connects.mock.calls.length, rows };
    }

    it("the use is refused before any adapter is called: no login in clear, one failed row that claims none", async ({
      onTestFinished,
    }) => {
      const { use, logins, handed, dials, rows } = await useWithoutTls(true, onTestFinished);

      expect(logins, "logins in clear").toBe(0);
      expect({ handed, dials }).toEqual({ handed: 0, dials: 0 });
      const refusal = await expectVaultError(() => use, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
      expect(rows).toMatchObject([
        { success: false, detail: { engine, error: "PQ_KEY_EXCHANGE_REQUIRED" } },
      ]);
      expect(rows[0]?.detail).not.toHaveProperty("tls_opt_out");
    });

    it("without the field the login goes out in clear as before", async ({ onTestFinished }) => {
      const { logins, handed, rows } = await useWithoutTls(false, onTestFinished);

      expect(logins, "logins in clear").toBeGreaterThan(0);
      expect(handed).toBe(1);
      expect(rows).toMatchObject([{ detail: { engine, tls_opt_out: true } }]);
    });
  });

  it("without the field the shape of a refusal keeps the driver's code", async () => {
    const sql = new MockAdapter({ connectError: alert40() });
    const command = new MockCommandAdapter({ error: alert40() });
    const injector = new DatabaseInjector(
      null,
      { postgresql: sql, mysql: sql },
      { redis: command, mongodb: command },
    );
    await expectVaultError(() => executeWith(injector, engine, { port: 1 }, false), code);
  });
});

it.each(["postgresql", "mysql"] as const)(
  "%s: an alert 40 during the query keeps DB_QUERY_FAILED, the exchange having been agreed at the connect",
  async (engine) => {
    const sql = new MockAdapter({ queryError: alert40() });
    const injector = new DatabaseInjector(null, { postgresql: sql, mysql: sql });
    await expectVaultError(
      () => executeWith(injector, engine, { port: 1 }, true),
      ErrorCode.DB_QUERY_FAILED,
    );
  },
);
