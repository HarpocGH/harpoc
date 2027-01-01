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

/** Behind it the session file holds what the engine's last slide wrote (test seam — private method). */
export function slideSettled(engine: object): Promise<void> {
  return (engine as { settleSessionSlide(): Promise<void> }).settleSessionSlide();
}

/**
 * Each row under `principal`, the newest first, as its type, its outcome and its code. A row under
 * another principal or under none is not in it: a row that claims a whole trail reads that.
 */
export function trailUnder(
  engine: {
    queryAudit(options: object): {
      principal_id: string | null;
      event_type: AuditEventType;
      success: boolean;
      detail: Record<string, unknown> | null;
    }[];
  },
  principal: string,
): [type: AuditEventType, success: boolean, code: unknown][] {
  return engine
    .queryAudit({})
    .filter((row) => row.principal_id === principal)
    .map((row) => [row.event_type, row.success, row.detail?.error]);
}

/** The `secret.use` rows of the secret `handle` names. */
export async function handleUseRows<Row>(
  engine: {
    resolveSecretId(handle: string): Promise<string>;
    queryAudit(options: { secretId: string; eventType: AuditEventType }): Row[];
  },
  handle: string,
): Promise<Row[]> {
  const secretId = await engine.resolveSecretId(handle);
  return engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_USE });
}
