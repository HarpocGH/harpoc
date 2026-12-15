import { AuditEventType } from "@harpoc/shared";

/** The connection of an engine's store, its private `store.db`, typed as the caller's handle `H` (test seam). */
export function storeDbOf<H>(engine: object): H {
  return (engine as { store: { db: H } }).store.db;
}

interface CountHandle {
  prepare(sql: string): { get(...params: unknown[]): unknown };
}

/**
 * The number of audit rows whose type is not `vault.read`, counted in the
 * engine's store rather than through `queryAudit` (test seam — private field).
 */
export function nonReadAuditCount(engine: object): number {
  const row = storeDbOf<CountHandle>(engine)
    .prepare("SELECT COUNT(*) AS count FROM audit_log WHERE event_type != ?")
    .get(AuditEventType.VAULT_READ) as { count: number };
  return row.count;
}
