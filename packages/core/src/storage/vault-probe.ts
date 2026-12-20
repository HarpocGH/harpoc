import { existsSync, readFileSync } from "node:fs";
import Database from "better-sqlite3";
import { errnoOf, VaultError } from "@harpoc/shared";
import { isForeignDatabase, openFailure, refuseTrimmablePath, storeCode } from "./sqlite-store.js";

/**
 * A read-only open of a database in WAL mode makes its `-wal` and `-shm` and leaves them. Where
 * no log stands beside the file every committed page is in it: the file is read whole and opened
 * from memory, its format bytes set to the rollback journal's (a WAL image cannot be opened
 * there). Where a log stands, the file is opened read-only in place, so the log is read too.
 */
function openReadOnly(dbPath: string): Database.Database | null {
  if (existsSync(`${dbPath}-wal`) && existsSync(dbPath)) {
    return new Database(dbPath, { readonly: true, fileMustExist: true });
  }
  let image: Buffer;
  try {
    image = readFileSync(dbPath);
  } catch (err) {
    const code = errnoOf(err);
    if (code === "ENOENT" || code === "ENOTDIR") return null;
    throw err;
  }
  if (image[19] === 2) {
    image[18] = 1;
    image[19] = 1;
  }
  return new Database(image, { readonly: true });
}

/**
 * Whether the database at `dbPath` holds a vault (a `vault_id` row), read without a migration
 * and without changing the file: false for no file, an empty file, a database without objects
 * of its own and one whose `vault_meta` holds no such row; `DATABASE_ERROR` for a file that is
 * no database and for another application's database, as the store refuses it. A path the store
 * refuses (`refuseTrimmablePath`) it refuses alike, before any read.
 */
export function databaseHoldsVault(dbPath: string): boolean {
  refuseTrimmablePath(dbPath);
  let db: Database.Database | null = null;
  try {
    db = openReadOnly(dbPath);
    if (db === null) return false;
    if (isForeignDatabase(db)) {
      throw openFailure("not a vault");
    }
    const table = db
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta'")
      .get();
    if (table === undefined) return false;
    return db.prepare("SELECT 1 FROM vault_meta WHERE key = 'vault_id'").get() !== undefined;
  } catch (err) {
    if (err instanceof VaultError) throw err;
    throw openFailure(storeCode(err));
  } finally {
    db?.close();
  }
}
