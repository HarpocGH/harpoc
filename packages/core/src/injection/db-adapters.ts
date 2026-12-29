import { Socket, createConnection as netConnect } from "node:net";
import type { LookupFunction } from "node:net";
import { checkServerIdentity } from "node:tls";
import type { PeerCertificate } from "node:tls";
import type { DatabaseEngine } from "@harpoc/shared";
import { VaultError } from "@harpoc/shared";
import { MongoAdapter } from "./mongo-adapter.js";
import { pqTlsOptions } from "./pq-tls.js";
import { RedisAdapter } from "./redis-adapter.js";

/**
 * Engine-agnostic database access seam. Each adapter assembles the connection
 * in-process (request-mediated injection, thesis §4.5.5) with TLS + server-cert
 * verification by default, executes a single query and normalizes the result.
 * Drivers are imported lazily so a vault that never runs a database action does
 * not pay their load cost.
 */

/** TLS policy for a connection: `false` disables TLS (audited opt-out); an object requires it. */
export type DbTlsOptions = false | { ca?: string };

export interface DbConnectOptions {
  /**
   * Logical target host as requested — TLS identity is verified against this
   * name, or against `servername` when configured.
   */
  host: string;
  /**
   * `database.servername` when configured: the TLS identity — the SNI name and
   * the certificate-verification name — in place of `host`.
   */
  servername?: string;
  port: number;
  /**
   * Network address to dial: the SSRF-validated address from the pre-flight DNS
   * lookup when `host` is a hostname, otherwise `host` itself. Adapters must
   * connect to this address — never re-resolve `host` — so DNS rebinding cannot
   * retarget the connection between validation and connect.
   */
  address: string;
  /**
   * The lookup every dial goes through: for the name `localhost` it serves the
   * loopback answers the validator judged, for any other name it fails
   * `ENOTFOUND`; an address literal never asks it. An adapter hands it to its
   * driver's socket so nothing resolves `address` again.
   */
  lookup: LookupFunction;
  user: string;
  password: string;
  database: string;
  tls: DbTlsOptions;
  /**
   * Requires a post-quantum key exchange of the TLS connection. Never set beside `tls: false`,
   * which `DatabaseInjector` refuses, so an adapter need not.
   */
  pqKeyExchange?: boolean;
  timeoutMs: number;
  signal?: AbortSignal;
}

export interface DbQueryResult {
  rows: unknown[];
  fields: { name: string }[];
  rowCount: number | null;
  command?: string;
}

export interface DbConnection {
  query(sql: string, params?: unknown[]): Promise<DbQueryResult>;
  end(): Promise<void>;
}

export interface DbEngineAdapter {
  connect(opts: DbConnectOptions): Promise<DbConnection>;
}

/**
 * Seam for command-style engines (redis, mongodb — v1.3) that have no
 * SQL-shaped `query`/`params`/result-set model: a single generic command in,
 * a single normalized result out. `command` is `unknown` here (the caller
 * validates its shape per engine via `databaseActionSchema`'s per-engine
 * refinement) so this interface stays engine-agnostic.
 */
export interface DbCommandAdapter {
  execute(opts: DbConnectOptions, command: unknown): Promise<DbQueryResult>;
}

/** Engines dispatched through `DbEngineAdapter.connect(...).query(...)`. */
export type DbSqlEngine = typeof DatabaseEngine.POSTGRESQL | typeof DatabaseEngine.MYSQL;
/** Engines dispatched through `DbCommandAdapter.execute` (v1.3). */
export type DbCommandEngine = typeof DatabaseEngine.REDIS | typeof DatabaseEngine.MONGODB;

export const DB_CLOSE_GRACE_MS = 1_000;

/**
 * TLS server-identity check bound to the configured TLS identity —
 * `database.servername` when set, else the LOGICAL host — whatever address the
 * socket ended up dialing. Node derives the name to verify as
 * `servername || options.host || socket._host || "localhost"`, and without an
 * override neither driver supplies a servername for an IP-literal target (SNI
 * forbids it), so without this the check runs against the wrong name.
 */
export function identityCheckerFor(host: string) {
  return (_derivedHost: string, cert: PeerCertificate): Error | undefined =>
    checkServerIdentity(host, cert);
}

/**
 * Dial the pinned address while presenting the logical host (or
 * `database.servername` when configured) as the socket's name, so a driver
 * that leaves the TLS identity to Node's own derivation verifies against the
 * target the vault validated rather than the "localhost" default. `_host` is
 * exactly the field Node consults; `net.connect` sets it for hostname dials
 * but returns early — leaving it unset — for IP literals.
 * Empirically verified against Node v24.13.1.
 */
function dialPinned(opts: DbConnectOptions): Socket {
  const socket = netConnect({ port: opts.port, host: opts.address, lookup: opts.lookup });
  socket.setNoDelay(true);
  (socket as Socket & { _host?: string })._host = opts.servername ?? opts.host;
  return socket;
}

/**
 * The socket pg's `stream` option builds: pg calls `connect(port, host)` on
 * it, which dials through `lookup`, so the name `localhost` reaches its judged
 * answers alone (pg 8 takes no lookup of its own).
 */
function lookupSocket(lookup: LookupFunction): Socket {
  const socket = new Socket();
  const connect = socket.connect.bind(socket);
  socket.connect = ((port: number, host: string) =>
    connect({ port, host, lookup })) as Socket["connect"];
  return socket;
}

class PostgresAdapter implements DbEngineAdapter {
  async connect(opts: DbConnectOptions): Promise<DbConnection> {
    const { default: pg } = await import("pg");
    if (opts.signal?.aborted) throw VaultError.vaultLocked();
    // Dial the pinned address; `servername` keeps SNI + certificate hostname
    // verification on `database.servername` when configured, else on the
    // logical host (pg self-derives servername only for hostname dials, so it
    // must be explicit when connecting by IP). An IP-literal target sends SNI
    // only when an override is configured, so the identity check is bound
    // explicitly — pg forwards unknown ssl keys to tls.connect.
    const pinned = opts.address !== opts.host;
    const servername = opts.servername ?? (pinned ? opts.host : undefined);
    const client = new pg.Client({
      host: opts.address,
      port: opts.port,
      user: opts.user,
      password: opts.password,
      database: opts.database,
      ssl:
        opts.tls === false
          ? false
          : {
              rejectUnauthorized: true,
              ca: opts.tls.ca,
              checkServerIdentity: identityCheckerFor(opts.servername ?? opts.host),
              ...(servername === undefined ? {} : { servername }),
              ...(opts.pqKeyExchange ? pqTlsOptions() : {}),
            },
      connectionTimeoutMillis: opts.timeoutMs,
      statement_timeout: opts.timeoutMs,
      query_timeout: opts.timeoutMs,
      stream: () => lookupSocket(opts.lookup),
    });
    await client.connect();
    return {
      async query(sql: string, params?: unknown[]): Promise<DbQueryResult> {
        const res = await client.query(sql, params as unknown[] | undefined);
        return {
          rows: res.rows as unknown[],
          fields: (res.fields ?? []).map((f) => ({ name: f.name })),
          rowCount: res.rowCount,
          command: res.command,
        };
      },
      async end(): Promise<void> {
        await client.end();
      },
    };
  }
}

class MysqlAdapter implements DbEngineAdapter {
  async connect(opts: DbConnectOptions): Promise<DbConnection> {
    const mysql = await import("mysql2/promise");
    if (opts.signal?.aborted) throw VaultError.vaultLocked();
    // mysql2 derives the TLS servername from `host` and offers no override, so
    // `host` carries the TLS identity (the configured servername, else the
    // logical name) and the address is dialed through a custom socket factory.
    // `verifyIdentity` must be set UNCONDITIONALLY: without it mysql2 swaps
    // checkServerIdentity for a no-op and never verifies the certificate
    // hostname at all, so any certificate from any trusted CA — for any name —
    // is accepted and a pinned `ca_pem` degrades from "this endpoint" to
    // "anything holding a cert from this CA". mysql2 ignores an
    // ssl.checkServerIdentity of ours (it picks the function itself), hence the
    // socket-side binding in dialPinned.
    let socket: Socket | undefined;
    const conn = await mysql.createConnection({
      host: opts.servername ?? opts.host,
      port: opts.port,
      user: opts.user,
      password: opts.password,
      database: opts.database,
      ssl:
        opts.tls === false
          ? undefined
          : {
              rejectUnauthorized: true,
              ca: opts.tls.ca,
              verifyIdentity: true,
              ...(opts.pqKeyExchange ? pqTlsOptions() : {}),
            },
      // From 3.26 the driver refuses to fetch the server's RSA key without TLS, which would fail a
      // use under the audited opt-out wherever the server asks for full authentication.
      allowPublicKeyRetrieval: opts.tls === false,
      connectTimeout: opts.timeoutMs,
      stream: () => {
        socket = dialPinned(opts);
        return socket;
      },
    });
    let interrupted = false;
    const cut = (): void => {
      socket?.destroy();
      conn.destroy();
    };
    return {
      async query(sql: string, params?: unknown[]): Promise<DbQueryResult> {
        try {
          const [rows, fields] = await conn.query({ sql, timeout: opts.timeoutMs }, params);
          const rowArray = Array.isArray(rows) ? (rows as unknown[]) : [];
          const fieldArray = Array.isArray(fields)
            ? (fields as { name: string }[]).map((f) => ({ name: f.name }))
            : [];
          return {
            rows: rowArray,
            fields: fieldArray,
            rowCount: Array.isArray(rows) ? rowArray.length : null,
          };
        } catch (err) {
          const code = (err as { code?: unknown } | null | undefined)?.code;
          if (code === "PROTOCOL_SEQUENCE_TIMEOUT") interrupted = true;
          throw err;
        }
      },
      async end(): Promise<void> {
        const ending = (): Promise<void> =>
          new Promise<void>((resolve) => {
            resolve(conn.end());
          });
        if (interrupted || !(await settlesWithin(ending(), DB_CLOSE_GRACE_MS))) cut();
      },
    };
  }
}

function settlesWithin(promise: Promise<unknown>, ms: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise.then(
      () => true,
      () => true,
    ),
    new Promise<boolean>((resolve) => {
      timer = setTimeout(() => {
        resolve(false);
      }, ms);
    }),
  ]).finally(() => {
    clearTimeout(timer);
  });
}

/** Default engine adapters (SQL engines: postgresql, mysql). Callers may substitute a mock adapter in tests. */
export function defaultDbAdapters(): Partial<Record<DbSqlEngine, DbEngineAdapter>> {
  return {
    postgresql: new PostgresAdapter(),
    mysql: new MysqlAdapter(),
  };
}

/**
 * Default command adapters (command-style engines: redis, mongodb). Both
 * drivers are lazy-imported inside their adapter's `execute` — instantiating
 * the adapter here does not load either.
 */
export function defaultDbCommandAdapters(): Partial<Record<DbCommandEngine, DbCommandAdapter>> {
  return {
    redis: new RedisAdapter(),
    mongodb: new MongoAdapter(),
  };
}
