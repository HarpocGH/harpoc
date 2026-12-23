import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { CREATE_VAULT_META, LATEST_SCHEMA_VERSION } from "./schema.js";
import { SqliteStore } from "./sqlite-store.js";

const TEXT = "a file of text, no database\n".repeat(8);
const NOT_A_VAULT = "Database error: Failed to open database (not a vault)";
const STAMP_13 = "INSERT INTO vault_meta VALUES ('schema_version', '13');";
const VAULT_ID = "01890000-0000-7000-8000-000000000001";
const win32 = process.platform === "win32";

const WAYS = [
  ["the constructor", (path: string) => new SqliteStore(path)],
  ["openExisting", (path: string) => SqliteStore.openExisting(path)],
] as const;

let dir: string;
let store: SqliteStore | null = null;
let close: MockInstance;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-open-"));
  close = vi.spyOn(Database.prototype, "close");
});

afterEach(() => {
  store?.close();
  store = null;
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function onRawDb<T>(path: string, run: (db: Database.Database) => T): T {
  const db = new Database(path);
  try {
    return run(db);
  } finally {
    db.close();
  }
}

function schemaNames(path: string): string[] {
  return onRawDb(path, (db) =>
    (db.prepare("SELECT name FROM sqlite_master ORDER BY name").all() as { name: string }[]).map(
      (row) => row.name,
    ),
  );
}

describe("the constructor over a file it cannot open as a store", () => {
  it("a file of text: DATABASE_ERROR naming SQLITE_NOTADB, the driver's handle closed and the file removable right after", async () => {
    const path = join(dir, "text.vault.db");
    writeFileSync(path, TEXT);

    const err = await expectVaultError(() => new SqliteStore(path), ErrorCode.DATABASE_ERROR);

    expect(err.message).toBe("Database error: Failed to open database (SQLITE_NOTADB)");
    expect(close).toHaveBeenCalledTimes(1);
    unlinkSync(path);
    expect(existsSync(path)).toBe(false);
  });

  it.skipIf(process.getuid?.() === 0)(
    "a read-only rollback-mode database that holds vault_meta: DATABASE_ERROR naming SQLITE_READONLY, the driver's handle closed and the file removable right after (skipped as root, whom a file's mode does not refuse)",
    async () => {
      const path = join(dir, "read-only.vault.db");
      const made = new SqliteStore(path);
      made.db.pragma("journal_mode = DELETE");
      made.close();
      chmodSync(path, 0o444);
      close.mockClear();

      const err = await expectVaultError(() => new SqliteStore(path), ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe("Database error: Failed to open database (SQLITE_READONLY)");
      expect(close).toHaveBeenCalledTimes(1);
      unlinkSync(path);
      expect(existsSync(path)).toBe(false);
    },
  );

  it("a path of spaces: DATABASE_ERROR, what it throws for the empty path, and no entry made in the working directory", async () => {
    const refused = await expectVaultError(() => new SqliteStore(""), ErrorCode.DATABASE_ERROR);
    const saved = process.cwd();
    process.chdir(dir);
    try {
      const err = await expectVaultError(() => {
        store = new SqliteStore("  ");
      }, ErrorCode.DATABASE_ERROR);
      expect(err.message).toBe(refused.message);
    } finally {
      process.chdir(saved);
    }

    expect(readdirSync(dir)).toEqual([]);
  });
});

describe("SqliteStore.openExisting", () => {
  const ABSENT: readonly (readonly [string, () => string])[] = [
    ["a path without a file", () => join(dir, "absent.vault.db")],
    ["a path in a directory that does not exist", () => join(dir, "missing", "absent.vault.db")],
    [
      "a path whose parent is a file",
      () => {
        writeFileSync(join(dir, "parent"), TEXT);
        return join(dir, "parent", "absent.vault.db");
      },
    ],
  ];

  it.each(ABSENT)("null for %s, nothing created", (_, place) => {
    const path = place();
    const before = readdirSync(dir);

    store = SqliteStore.openExisting(path);

    expect(store).toBeNull();
    expect(readdirSync(dir)).toEqual(before);
  });

  it("DATABASE_ERROR for a directory at the path, the directory left as it was", async () => {
    const path = join(dir, "a-directory");
    mkdirSync(path);

    const err = await expectVaultError(() => {
      store = SqliteStore.openExisting(path);
    }, ErrorCode.DATABASE_ERROR);

    expect(err.message.startsWith("Database error: Failed to open database (")).toBe(true);
    expect(readdirSync(path)).toEqual([]);
  });

  it("a zero-byte file opens as an empty store", () => {
    const path = join(dir, "empty.vault.db");
    writeFileSync(path, "");

    store = SqliteStore.openExisting(path);

    expect(store).not.toBeNull();
    expect(store?.getMeta("schema_version")).toBe(String(LATEST_SCHEMA_VERSION));
    expect(store?.getMeta("vault_id")).toBeUndefined();
  });

  it.each([
    ["the empty path", ""],
    ["a path of spaces", "  "],
  ])("%s throws what the constructor throws for the empty path", async (_, path) => {
    const refused = await expectVaultError(() => new SqliteStore(""), ErrorCode.DATABASE_ERROR);

    const err = await expectVaultError(() => {
      store = SqliteStore.openExisting(path);
    }, ErrorCode.DATABASE_ERROR);

    expect(err.message).toBe(refused.message);
  });
});

describe("a path with white space around it", () => {
  const PADDED = [
    ["a space", "x.db "],
    ["a no-break space", "x.db\u00a0"],
  ] as const;

  it.each(
    WAYS.flatMap(([way, open]) => PADDED.map(([label, name]) => [way, label, name, open] as const)),
  )(
    "%s refuses a path that ends with %s: DATABASE_ERROR (EINVAL), the directory left empty",
    async (_, __, name, open) => {
      const err = await expectVaultError(() => {
        store = open(join(dir, name));
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe("Database error: Failed to open database (EINVAL)");
      expect(readdirSync(dir)).toEqual([]);
    },
  );

  it.each(WAYS)(
    "%s refuses a relative path that begins with a space: DATABASE_ERROR (EINVAL), the working directory left empty",
    async (_, open) => {
      const saved = process.cwd();
      process.chdir(dir);
      try {
        const err = await expectVaultError(() => {
          store = open(" x.db");
        }, ErrorCode.DATABASE_ERROR);
        expect(err.message).toBe("Database error: Failed to open database (EINVAL)");
      } finally {
        process.chdir(saved);
      }

      expect(readdirSync(dir)).toEqual([]);
    },
  );
});

// Windows drops the dots and spaces that end a final name at the driver's open; node keeps them.
describe.runIf(win32)("a path whose final name ends in a dot or a space (win32)", () => {
  const DROPPED = [
    ["a dot", "x.db."],
    ["two dots", "x.db.."],
    ["a space and a dot", "x.db ."],
    ["a dot, a space and a dot", "x.db. ."],
    ["a dot, a separator behind it", "x.db.\\"],
    ["a dot, a last `.` behind it", "x.db.\\."],
  ] as const;

  it.each(
    WAYS.flatMap(([way, open]) =>
      DROPPED.map(([label, name]) => [way, label, name, open] as const),
    ),
  )(
    "%s refuses a path that ends in %s: DATABASE_ERROR (EINVAL), the directory left empty",
    async (_, __, name, open) => {
      const err = await expectVaultError(() => {
        store = open(`${dir}\\${name}`);
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe("Database error: Failed to open database (EINVAL)");
      expect(readdirSync(dir)).toEqual([]);
    },
  );

  it.each(WAYS)(
    "%s does not open the vault at `x.db` as `x.db.`: DATABASE_ERROR (EINVAL), its bytes unchanged and nothing beside it",
    async (_, open) => {
      const path = join(dir, "x.db");
      const made = new SqliteStore(path);
      made.setMeta("vault_id", VAULT_ID);
      made.close();
      const bytes = readFileSync(path);

      const err = await expectVaultError(() => {
        store = open(`${path}.`);
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe("Database error: Failed to open database (EINVAL)");
      expect(readFileSync(path).equals(bytes)).toBe(true);
      expect(readdirSync(dir)).toEqual(["x.db"]);
    },
  );

  const TAKEN = [
    ["a dot and a space inside the name", "x. y .db", "x. y .db"],
    ["a name that is only an extension", ".db", ".db"],
    ["a last `.`, which names the file before it", "x.db\\.", "x.db"],
    ["a `.` and a `..` before the name", ".\\sub\\..\\x.db", "x.db"],
  ] as const;

  it.each(TAKEN)("%s (%j) is taken as before, the store at %j alone", (_, name, at) => {
    store = new SqliteStore(`${dir}\\${name}`);
    store.setMeta("vault_id", VAULT_ID);
    store.close();

    expect(readdirSync(dir)).toEqual([at]);
    store = SqliteStore.openExisting(`${dir}\\${name}`);
    expect(store?.getMeta("vault_id")).toBe(VAULT_ID);
  });

  it("a directory name that ends in a dot is not this refusal's: the driver's SQLITE_CANTOPEN, as before", async () => {
    const parent = join(dir, "v.");
    mkdirSync(parent);

    const err = await expectVaultError(() => {
      store = new SqliteStore(join(parent, "y.db"));
    }, ErrorCode.DATABASE_ERROR);

    expect(err.message).toBe("Database error: Failed to open database (SQLITE_CANTOPEN)");
  });
});

describe.skipIf(win32)("a path whose final name ends in a dot (POSIX, where it is a name)", () => {
  it.each(WAYS)("%s opens `x.db.` at its own name, beside a file at `x.db`", (_, open) => {
    writeFileSync(join(dir, "x.db"), TEXT);
    const path = join(dir, "x.db.");
    const made = new SqliteStore(path);
    made.setMeta("vault_id", VAULT_ID);
    made.close();

    store = open(path);

    expect(store?.getMeta("vault_id")).toBe(VAULT_ID);
    store?.close();
    expect(readdirSync(dir).sort()).toEqual(["x.db", "x.db."]);
    expect(readFileSync(join(dir, "x.db"), "utf8")).toBe(TEXT);
  });
});

describe("a database that is no vault's", () => {
  it.each(WAYS)(
    "a rollback-mode database with a table of its own: %s throws DATABASE_ERROR (not a vault), the driver's handle closed, its bytes unchanged and nothing beside it",
    async (_, open) => {
      const path = join(dir, "other.db");
      onRawDb(path, (db) =>
        db.exec(
          "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) VALUES ('kept');",
        ),
      );
      const bytes = readFileSync(path);
      expect([bytes[18], bytes[19]]).toEqual([1, 1]);
      close.mockClear();

      const err = await expectVaultError(() => {
        store = open(path);
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe(NOT_A_VAULT);
      expect(close).toHaveBeenCalledTimes(1);
      expect(readFileSync(path).equals(bytes)).toBe(true);
      expect(readdirSync(dir)).toEqual(["other.db"]);
    },
  );

  const OTHER_META = [
    [
      "columns of its own",
      "CREATE TABLE vault_meta (id INTEGER PRIMARY KEY, note TEXT); INSERT INTO vault_meta (note) VALUES ('theirs');",
    ],
    [
      "the vault's columns, not STRICT, a schema_version of 13 in it",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL); INSERT INTO vault_meta VALUES ('schema_version', '13');",
    ],
    [
      "STRICT with a third column",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, note TEXT) STRICT;",
    ],
    [
      "STRICT with a generated column",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, g TEXT GENERATED ALWAYS AS (key) VIRTUAL) STRICT;",
    ],
    [
      "STRICT with a nullable value",
      "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT) STRICT;",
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
      "the vault's columns WITHOUT ROWID, a schema_version of 13 in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID; ${STAMP_13}`,
    ],
    [
      "the vault's columns with a COLLATE on key, a schema_version of 13 in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY COLLATE NOCASE, value TEXT NOT NULL) STRICT; ${STAMP_13}`,
    ],
    [
      "the vault's columns with a CHECK on value, a schema_version of 13 in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK (value <> '')) STRICT; ${STAMP_13}`,
    ],
    [
      "the vault's columns with PRIMARY KEY ON CONFLICT IGNORE, a schema_version of 13 in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY ON CONFLICT IGNORE, value TEXT NOT NULL) STRICT; ${STAMP_13}`,
    ],
    [
      "the vault's columns on one line, a schema_version of 13 in it",
      `CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT; ${STAMP_13}`,
    ],
  ] as const;

  it.each(
    WAYS.flatMap(([way, open]) =>
      OTHER_META.map(([label, sql]) => [label, way, sql, open] as const),
    ),
  )(
    "a rollback-mode database whose vault_meta is not the vault's (%s): %s throws DATABASE_ERROR (not a vault), the driver's handle closed, its bytes unchanged and nothing beside it",
    async (_, __, sql, open) => {
      const path = join(dir, "other.db");
      onRawDb(path, (db) =>
        db.exec(sql + " CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);"),
      );
      const bytes = readFileSync(path);
      expect([bytes[18], bytes[19]]).toEqual([1, 1]);
      close.mockClear();

      const err = await expectVaultError(() => {
        store = open(path);
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe(NOT_A_VAULT);
      expect(close).toHaveBeenCalledTimes(1);
      expect(readFileSync(path).equals(bytes)).toBe(true);
      expect(readdirSync(dir)).toEqual(["other.db"]);
    },
  );

  it.each(WAYS)(
    "a vault whose vault_meta was renamed away and back, in rollback mode: %s throws DATABASE_ERROR (not a vault), the driver's handle closed, its bytes unchanged and nothing beside it",
    async (_, open) => {
      const path = join(dir, "renamed.vault.db");
      const made = new SqliteStore(path);
      made.setMeta("vault_id", VAULT_ID);
      made.close();
      onRawDb(path, (db) => {
        db.exec(
          "ALTER TABLE vault_meta RENAME TO vault_meta_away; ALTER TABLE vault_meta_away RENAME TO vault_meta;",
        );
        db.pragma("journal_mode = DELETE");
      });
      const bytes = readFileSync(path);
      expect([bytes[18], bytes[19]]).toEqual([1, 1]);
      close.mockClear();

      const err = await expectVaultError(() => {
        store = open(path);
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe(NOT_A_VAULT);
      expect(close).toHaveBeenCalledTimes(1);
      expect(readFileSync(path).equals(bytes)).toBe(true);
      expect(readdirSync(dir)).toEqual(["renamed.vault.db"]);
    },
  );

  it.each(WAYS)(
    "a UTF-16 database whose vault_meta holds the store's own text, a schema_version of 13 in it: %s takes it as a vault",
    (_, open) => {
      const path = join(dir, "utf16.vault.db");
      onRawDb(path, (db) => {
        db.pragma("encoding = 'UTF-16le'");
        db.exec(
          `${CREATE_VAULT_META} ${STAMP_13} CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);`,
        );
      });

      store = open(path);

      expect(store?.db.pragma("encoding", { simple: true })).toBe("UTF-16le");
      expect(store?.getMeta("schema_version")).toBe("13");
    },
  );

  it.each(WAYS)(
    "a vault the store built in a UTF-16 database without objects: %s reopens it",
    (_, open) => {
      const path = join(dir, "utf16.vault.db");
      onRawDb(path, (db) => {
        db.pragma("encoding = 'UTF-16le'");
        db.exec("CREATE TABLE gone (x); DROP TABLE gone;");
      });
      const made = new SqliteStore(path);
      made.setMeta("vault_id", VAULT_ID);
      made.close();

      store = open(path);

      expect(store?.db.pragma("encoding", { simple: true })).toBe("UTF-16le");
      expect(store?.getMeta("vault_id")).toBe(VAULT_ID);
    },
  );

  it.runIf(process.platform !== "win32")(
    "a rollback-mode database with a table of its own at mode 0644: the constructor throws DATABASE_ERROR (not a vault) and its mode reads 0644 afterwards (off win32 alone, where the store sets no mode)",
    async () => {
      const path = join(dir, "other.db");
      onRawDb(path, (db) => db.exec("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);"));
      chmodSync(path, 0o644);

      const err = await expectVaultError(() => {
        store = new SqliteStore(path);
      }, ErrorCode.DATABASE_ERROR);

      expect(err.message).toBe(NOT_A_VAULT);
      expect(statSync(path).mode & 0o777).toBe(0o644);
    },
  );

  const TAKEN: readonly (readonly [string, (path: string) => void])[] = [
    ["an empty file", (path) => writeFileSync(path, "")],
    [
      "a database without objects",
      (path) => {
        onRawDb(path, (db) => db.exec("CREATE TABLE gone (x); DROP TABLE gone;"));
        expect(schemaNames(path)).toEqual([]);
      },
    ],
    [
      "a database that holds SQLite's own tables alone (sqlite_stat1 and sqlite_stat4, as ANALYZE leaves them)",
      (path) => {
        onRawDb(path, (db) => db.exec("ANALYZE;"));
        expect(schemaNames(path)).toEqual(["sqlite_stat1", "sqlite_stat4"]);
      },
    ],
  ];

  it.each(TAKEN)("%s is taken as an empty store", (_, make) => {
    const path = join(dir, "taken.vault.db");
    make(path);

    store = new SqliteStore(path);

    expect(store.getMeta("schema_version")).toBe(String(LATEST_SCHEMA_VERSION));
    expect(store.getMeta("vault_id")).toBeUndefined();
  });
});
