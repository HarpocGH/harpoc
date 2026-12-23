import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "../vault-engine.js";
import { CREATE_VAULT_META } from "./schema.js";
import { SqliteStore } from "./sqlite-store.js";
import { databaseHoldsVault } from "./vault-probe.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const NOT_A_DATABASE = "Database error: Failed to open database (SQLITE_NOTADB)";
const NOT_A_VAULT = "Database error: Failed to open database (not a vault)";
const LONG_AGO = new Date("2020-01-02T03:04:05Z");
const VAULT_ID = "01890000-0000-7000-8000-000000000001";
const VAULT_ID_ROW = `INSERT INTO vault_meta VALUES ('vault_id', '${VAULT_ID}');`;

let dir: string;
let dbPath: string;
const opened: SqliteStore[] = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-probe-"));
  dbPath = join(dir, "probe.vault.db");
});

afterEach(() => {
  for (const store of opened.splice(0)) store.close();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function emptyFile(): void {
  writeFileSync(dbPath, "");
}

function databaseWith(sql: string): void {
  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.exec(sql);
  db.close();
}

function databaseWithoutVaultMeta(): void {
  databaseWith("CREATE TABLE other (key TEXT PRIMARY KEY, value TEXT)");
}

function schemaOnly(): void {
  new SqliteStore(dbPath).close();
}

function randomFile(): void {
  writeFileSync(dbPath, randomBytes(4096));
}

async function realVault(): Promise<void> {
  const engine = new VaultEngine({ dbPath, sessionPath: join(dir, "session.json") });
  try {
    await engine.initVault("probe-password-1");
  } finally {
    await engine.destroy();
  }
}

/** A store left open whose `vault_id` row stands in its write-ahead log, not yet in the file. */
function vaultInTheLog(): SqliteStore {
  const store = new SqliteStore(dbPath);
  opened.push(store);
  store.setMeta("vault_id", "01890000-0000-7000-8000-000000000001");
  return store;
}

describe("databaseHoldsVault", () => {
  it("no file: false, and none is made", () => {
    expect(databaseHoldsVault(dbPath)).toBe(false);
    expect(readdirSync(dir)).toEqual([]);
  });

  it("no file, a log left beside its name: false, and nothing is made", () => {
    writeFileSync(`${dbPath}-wal`, "");

    expect(databaseHoldsVault(dbPath)).toBe(false);
    expect(readdirSync(dir)).toEqual(["probe.vault.db-wal"]);
  });

  it("an empty file: false", () => {
    emptyFile();
    expect(databaseHoldsVault(dbPath)).toBe(false);
  });

  it("a database without vault_meta, a table of its own: DATABASE_ERROR (not a vault), the store's text, not wrapped as (unknown)", async () => {
    databaseWithoutVaultMeta();

    const err = await expectVaultError(() => databaseHoldsVault(dbPath), ErrorCode.DATABASE_ERROR);

    expect(err.message).toBe(NOT_A_VAULT);
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  const OTHER_META = [
    ["columns of its own", "CREATE TABLE vault_meta (id INTEGER PRIMARY KEY, note TEXT);"],
    ["a key and a column of its own", "CREATE TABLE vault_meta (key TEXT, data TEXT);"],
    [
      "the vault's columns, not STRICT, a schema_version of 13 in it",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL); INSERT INTO vault_meta VALUES ('schema_version', '13');",
    ],
    [
      "STRICT with a default on value",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT 'x') STRICT;",
    ],
    [
      "STRICT with a generated value",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL GENERATED ALWAYS AS (key) VIRTUAL) STRICT;",
    ],
    [
      "STRICT with one column whose quoted name spells the vault's two",
      'CREATE TABLE vault_meta ("key TEXT 1 1 1,value" TEXT NOT NULL) STRICT;',
    ],
    [
      "STRICT with a value of type ANY",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value ANY NOT NULL) STRICT;",
    ],
    [
      "STRICT with a unique key that is no primary key",
      "CREATE TABLE vault_meta (key TEXT NOT NULL UNIQUE, value TEXT NOT NULL) STRICT;",
    ],
    [
      "the vault's columns WITHOUT ROWID, a vault_id in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID; ${VAULT_ID_ROW}`,
    ],
    [
      "the vault's columns with a COLLATE on key, a vault_id in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY COLLATE NOCASE, value TEXT NOT NULL) STRICT; ${VAULT_ID_ROW}`,
    ],
    [
      "the vault's columns with a CHECK on value, a vault_id in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK (value <> '')) STRICT; ${VAULT_ID_ROW}`,
    ],
    [
      "the vault's columns with PRIMARY KEY ON CONFLICT IGNORE, a vault_id in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY ON CONFLICT IGNORE, value TEXT NOT NULL) STRICT; ${VAULT_ID_ROW}`,
    ],
    [
      "the vault's columns on one line, a vault_id in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT; ${VAULT_ID_ROW}`,
    ],
  ] as const;

  it.each(OTHER_META)(
    "a database whose vault_meta is not the vault's (%s): DATABASE_ERROR (not a vault), the store's text",
    async (_, sql) => {
      databaseWith(`${sql} CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);`);

      const err = await expectVaultError(
        () => databaseHoldsVault(dbPath),
        ErrorCode.DATABASE_ERROR,
      );

      expect(err.message).toBe(NOT_A_VAULT);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it("a vault whose vault_meta was renamed away and back: DATABASE_ERROR (not a vault), the store's text", async () => {
    const made = new SqliteStore(dbPath);
    made.setMeta("vault_id", VAULT_ID);
    made.close();
    const db = new Database(dbPath);
    try {
      db.exec(
        "ALTER TABLE vault_meta RENAME TO vault_meta_away; ALTER TABLE vault_meta_away RENAME TO vault_meta;",
      );
    } finally {
      db.close();
    }

    const err = await expectVaultError(() => databaseHoldsVault(dbPath), ErrorCode.DATABASE_ERROR);

    expect(err.message).toBe(NOT_A_VAULT);
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it("a UTF-16 database whose vault_meta holds the store's own text and a vault_id: true", () => {
    const db = new Database(dbPath);
    try {
      db.pragma("encoding = 'UTF-16le'");
      db.exec(
        `${CREATE_VAULT_META} ${VAULT_ID_ROW} CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);`,
      );
      expect(db.pragma("encoding", { simple: true })).toBe("UTF-16le");
    } finally {
      db.close();
    }

    expect(databaseHoldsVault(dbPath)).toBe(true);
  });

  it("a vault the store built in a UTF-16 database without objects: true", () => {
    const db = new Database(dbPath);
    try {
      db.pragma("encoding = 'UTF-16le'");
      db.exec("CREATE TABLE gone (x); DROP TABLE gone;");
    } finally {
      db.close();
    }
    const made = new SqliteStore(dbPath);
    made.setMeta("vault_id", VAULT_ID);
    const encoding = made.db.pragma("encoding", { simple: true });
    made.close();

    expect(encoding).toBe("UTF-16le");
    expect(databaseHoldsVault(dbPath)).toBe(true);
  });

  it("a store opened and closed, schema only, no vault_id row: false", () => {
    schemaOnly();
    expect(databaseHoldsVault(dbPath)).toBe(false);
  });

  it("a file that is no database: DATABASE_ERROR naming SQLite's code, never the driver's text", async () => {
    randomFile();

    const err = await expectVaultError(() => databaseHoldsVault(dbPath), ErrorCode.DATABASE_ERROR);

    expect(err.message).toBe(NOT_A_DATABASE);
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  const REFUSED_PATHS = [
    ["a path that ends with a space", "EINVAL", () => `${dbPath} `],
    ["a path that ends with a no-break space", "EINVAL", () => `${dbPath}\u00a0`],
    ["a relative path that begins with a space", "EINVAL", () => ` ${basename(dbPath)}`],
    ["the empty path", "ENOENT", () => ""],
    ["a path of spaces", "ENOENT", () => "  "],
  ] as const;

  it.each(REFUSED_PATHS)(
    "%s beside a vault, its directory the working one: DATABASE_ERROR (%s), as the store refuses it, nothing made",
    async (_, code, path) => {
      await realVault();
      const entries = readdirSync(dir);
      const saved = process.cwd();
      process.chdir(dir);

      try {
        const err = await expectVaultError(
          () => databaseHoldsVault(path()),
          ErrorCode.DATABASE_ERROR,
        );
        expect(err.message).toBe(`Database error: Failed to open database (${code})`);
      } finally {
        process.chdir(saved);
      }

      expect(readdirSync(dir)).toEqual(entries);
    },
  );

  const win32 = process.platform === "win32";

  // Windows drops the dots and spaces that end a final name at the driver's open; node keeps them.
  it.runIf(win32).each([
    ["a dot", "."],
    ["two dots", ".."],
    ["a space and a dot", " ."],
    ["a dot, a space and a dot", ". ."],
  ])(
    "a path that ends in %s beside a vault at the name without it: DATABASE_ERROR (EINVAL), as the store refuses it, nothing made (win32)",
    async (_, end) => {
      await realVault();
      const bytes = readFileSync(dbPath);
      const entries = readdirSync(dir);

      const err = await expectVaultError(
        () => databaseHoldsVault(`${dbPath}${end}`),
        ErrorCode.DATABASE_ERROR,
      );

      expect(err.message).toBe("Database error: Failed to open database (EINVAL)");
      expect(readFileSync(dbPath).equals(bytes)).toBe(true);
      expect(readdirSync(dir)).toEqual(entries);
    },
  );

  it.skipIf(win32)(
    "a vault whose final name ends in a dot, nothing at the name without it: true (POSIX, where it is a name)",
    () => {
      const made = new SqliteStore(`${dbPath}.`);
      made.setMeta("vault_id", VAULT_ID);
      made.close();

      expect(databaseHoldsVault(`${dbPath}.`)).toBe(true);
      expect(databaseHoldsVault(dbPath)).toBe(false);
      expect(readdirSync(dir)).toEqual(["probe.vault.db."]);
    },
  );

  it("a vault made by initVault: true", async () => {
    await realVault();
    expect(databaseHoldsVault(dbPath)).toBe(true);
  });

  it("a vault whose vault_id row stands in the write-ahead log of a live connection: true", () => {
    vaultInTheLog();
    expect(existsSync(`${dbPath}-wal`)).toBe(true);
    expect(databaseHoldsVault(dbPath)).toBe(true);
  });

  it("its handle is closed when it answers: the live connection's close is the last, its log and index go with it", () => {
    const store = vaultInTheLog();
    expect(databaseHoldsVault(dbPath)).toBe(true);

    store.close();

    expect(readdirSync(dir)).toEqual(["probe.vault.db"]);
  });

  const AT_REST = [
    ["an empty file", emptyFile],
    ["a database without vault_meta", databaseWithoutVaultMeta],
    ["a schema-only database", schemaOnly],
    ["a file that is no database", randomFile],
    ["a vault", realVault],
    ["a vault beside a live connection", vaultInTheLog],
  ] as const;

  it.each(AT_REST)(
    "%s: its bytes and modification time unchanged, and no file beside it that was not there",
    async (_, make) => {
      await make();
      utimesSync(dbPath, LONG_AGO, LONG_AGO);
      const bytes = readFileSync(dbPath);
      const { mtimeMs } = statSync(dbPath);
      const entries = readdirSync(dir);

      try {
        databaseHoldsVault(dbPath);
      } catch {
        /* a file that is no database and a database without vault_meta answer by their throw */
      }

      expect(readFileSync(dbPath).equals(bytes)).toBe(true);
      expect(statSync(dbPath).mtimeMs).toBe(mtimeMs);
      expect(readdirSync(dir)).toEqual(entries);
    },
  );
});
