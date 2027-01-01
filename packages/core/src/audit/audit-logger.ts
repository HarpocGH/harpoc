import type { PrincipalType } from "@harpoc/shared";
import { AAD_AUDIT_DETAIL_V2, AuditEventType, VaultError } from "@harpoc/shared";
import { encryptText } from "../crypto/plaintext.js";
import { wipeBuffer } from "../crypto/random.js";
import type { SqliteStore } from "../storage/sqlite-store.js";
import {
  AUDIT_CHAIN_GENESIS_BYTES,
  computeAuditRowHmac,
  deriveAuditChainKey,
} from "./audit-chain.js";
import type { UseMark } from "./attribution.js";
import { unwrittenRow } from "./unwritten-row.js";

export interface AuditLogOptions {
  eventType: AuditEventType;
  secretId?: string;
  principalType?: PrincipalType;
  principalId?: string;
  detail?: Record<string, unknown>;
  ipAddress?: string;
  sessionId?: string;
  success?: boolean;
  use?: UseMark;
}

/**
 * Writes encrypted audit log entries to the database.
 *
 * Detail ciphertext is bound to the row via a row-specific AAD (v2), and each
 * row carries an HMAC chain link over its fields plus the previous link, so a
 * holder of DB write access (but not the audit key) cannot swap detail blobs
 * between rows, tamper with the plaintext columns, or delete a row undetected.
 */
export class AuditLogger {
  private readonly chainKey: Uint8Array;
  private isSealed = false;

  constructor(
    private readonly store: SqliteStore,
    private readonly auditKey: Uint8Array,
  ) {
    this.chainKey = deriveAuditChainKey(auditKey);
  }

  get sealed(): boolean {
    return this.isSealed;
  }

  seal(): void {
    this.isSealed = true;
    wipeBuffer(this.chainKey);
  }

  log(options: AuditLogOptions): number {
    if (this.isSealed) throw VaultError.vaultLocked();
    const use = options.eventType === AuditEventType.SECRET_USE ? options.use : undefined;
    if (use?.ending !== undefined) throw use.ending;
    const {
      eventType,
      secretId,
      principalType,
      principalId,
      detail,
      ipAddress,
      sessionId,
      success = true,
    } = options;

    const timestamp = Date.now();

    let id: number;
    try {
      let detailEncrypted: Uint8Array | null = null;
      let detailIv: Uint8Array | null = null;
      let detailTag: Uint8Array | null = null;

      if (detail) {
        const encrypted = encryptText(
          this.auditKey,
          JSON.stringify(detail),
          AAD_AUDIT_DETAIL_V2(eventType, timestamp, secretId ?? null),
        );
        detailEncrypted = encrypted.ciphertext;
        detailIv = encrypted.iv;
        detailTag = encrypted.tag;
      }

      const eventRow = {
        timestamp,
        event_type: eventType,
        secret_id: secretId ?? null,
        principal_type: principalType ?? null,
        principal_id: principalId ?? null,
        detail_encrypted: detailEncrypted,
        detail_iv: detailIv,
        detail_tag: detailTag,
        ip_address: ipAddress ?? null,
        session_id: sessionId ?? null,
        success,
      };

      // SELECT-last + compute + INSERT in one transaction so concurrent writers
      // serialize on SQLite's lock and the chain stays linear.
      id = this.store.transaction(() => {
        const prev = this.store.getLastAuditRow()?.row_hmac ?? AUDIT_CHAIN_GENESIS_BYTES;
        const rowHmac = computeAuditRowHmac(this.chainKey, eventRow, prev);
        return this.store.insertAuditEvent(eventRow, rowHmac);
      });
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw unwrittenRow();
    }
    if (use !== undefined) use.recorded = true;
    return id;
  }
}
