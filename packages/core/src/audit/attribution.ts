import type {
  AccessInterface,
  CallerContext,
  InjectionPolicy,
  PrincipalType,
  ProxyTrustedBy,
} from "@harpoc/shared";
import { AuditEventType, ErrorCode, isProxyTrustedBy, VaultError } from "@harpoc/shared";
import type { AuditLogOptions } from "./audit-logger.js";

export interface UseMark {
  recorded: boolean;
  /**
   * What ended the use, its own row written or not: the logger answers a later `secret.use` row of
   * the use with it, so that the call names the cause, not what its context made of the abort.
   */
  ending?: VaultError;
}

/**
 * Per-invocation audit attribution threaded from the engine into the
 * injectors' audit writes (thesis §4.2.4 "by whom" / "through which
 * interface"). The injectors are engine-constructed singletons sharing one
 * AuditLogger, so attribution travels per call, never as constructor state.
 * Absent attribution marks the trusted local path (CLI, in-process SDK) —
 * those rows keep NULL principal columns by design; a `--allow-tokenless`
 * stdio server is attributed to `tokenless-stdio` instead.
 */
export interface AuditAttribution {
  principal_type?: PrincipalType;
  principal_id?: string;
  session_id?: string;
  interface?: AccessInterface;
  /** The caller's socket peer, landing in `ip_address`. */
  remote_address?: string;
  /** Carried from a tokenless caller (`proxySocketCaller`) into the encrypted detail. */
  tokenless?: true;
  /** Beside `tokenless` only: the way the caller came in, written right after the mark. */
  trusted_by?: ProxyTrustedBy;
  /** The policy the use has read requires a post-quantum key exchange; on its `secret.use` rows alone. */
  pq_key_exchange?: true;
  use?: UseMark;
}

/**
 * Build the attribution for one use_secret invocation from the caller (the
 * policy-enforcement channel) and the engine's session id. Returns undefined
 * when both are empty so the fully-local case writes byte-identical rows.
 */
export function attributionFromCaller(
  caller: CallerContext | undefined,
  sessionId: string | null | undefined,
): AuditAttribution | undefined {
  if (!caller && !sessionId) return undefined;
  const attribution: AuditAttribution = {};
  if (caller) {
    attribution.principal_type = caller.principal_type;
    attribution.principal_id = caller.principal_id;
    if (caller.interface) attribution.interface = caller.interface;
    if (caller.remote_address) attribution.remote_address = caller.remote_address;
    if (caller.tokenless) {
      attribution.tokenless = true;
      const by = caller.trusted_by;
      if (isProxyTrustedBy(by)) attribution.trusted_by = by;
    }
  }
  if (sessionId) attribution.session_id = sessionId;
  return attribution;
}

/**
 * The attribution of a use from its policy's read on. Every later row of the use takes it, so the
 * policy's mark reaches a row no step names it for.
 */
export function attributionUnderPolicy(
  attribution: AuditAttribution | undefined,
  policy: Pick<InjectionPolicy, "pq_key_exchange">,
): AuditAttribution | undefined {
  return policy.pq_key_exchange ? { ...attribution, pq_key_exchange: true } : attribution;
}

export function withoutUse(attribution: AuditAttribution): AuditAttribution {
  const unmarked = { ...attribution };
  delete unmarked.use;
  return unmarked;
}

/**
 * Interface tag for the encrypted detail of a caller-attributed engine row —
 * the engine's own audit sites stamp the principal columns directly and add
 * only this to their detail ("through which interface", ch4 §4.2.4), with
 * `tokenless: true` where the caller carries it and, after it, the way it came
 * in where that is one of the two.
 */
export function callerInterfaceDetail(caller: CallerContext | undefined): Record<string, unknown> {
  const detail: Record<string, unknown> = caller?.interface ? { interface: caller.interface } : {};
  if (caller?.tokenless) {
    detail.tokenless = true;
    const by = caller.trusted_by;
    if (isProxyTrustedBy(by)) detail.trusted_by = by;
  }
  return detail;
}

/**
 * The plaintext principal columns of a caller-attributed engine row — type,
 * id and the socket peer (`ip_address`) — spread into the log options
 * at every engine-inline audit site, so no site can carry the principal
 * without the address. Empty for the trusted local path.
 */
export function callerColumns(
  caller: CallerContext | undefined,
): Pick<AuditLogOptions, "principalType" | "principalId" | "ipAddress"> {
  if (!caller) return {};
  const columns: Pick<AuditLogOptions, "principalType" | "principalId" | "ipAddress"> = {
    principalType: caller.principal_type,
    principalId: caller.principal_id,
  };
  if (caller.remote_address) columns.ipAddress = caller.remote_address;
  return columns;
}

/**
 * Merge an attribution into an audit entry: principal, session and peer land
 * in the plaintext columns (covered by the row-chain HMAC), the interface, the
 * tokenless mark, the caller's way in and, on a `secret.use` row, the policy's
 * `pq_key_exchange` in the encrypted detail — ch4 §4.2.4 keeps the plaintext
 * envelope minimal.
 */
export function withAttribution(
  options: AuditLogOptions,
  attribution: AuditAttribution | undefined,
): AuditLogOptions {
  if (!attribution) return options;
  const merged: AuditLogOptions = { ...options };
  if (attribution.principal_type !== undefined) merged.principalType = attribution.principal_type;
  if (attribution.principal_id !== undefined) merged.principalId = attribution.principal_id;
  if (attribution.session_id !== undefined) merged.sessionId = attribution.session_id;
  if (attribution.remote_address !== undefined) merged.ipAddress = attribution.remote_address;
  if (attribution.use !== undefined) merged.use = attribution.use;
  if (attribution.interface !== undefined) {
    merged.detail = {
      ...(options.detail ?? {}),
      interface: attribution.interface,
    };
  }
  if (attribution.tokenless) {
    const by = attribution.trusted_by;
    merged.detail = {
      ...(merged.detail ?? {}),
      tokenless: true,
      ...(isProxyTrustedBy(by) ? { trusted_by: by } : {}),
    };
  }
  if (attribution.pq_key_exchange && options.eventType === AuditEventType.SECRET_USE) {
    merged.detail = { ...(merged.detail ?? {}), pq_key_exchange: true };
  }
  return merged;
}

/**
 * The code a failed row records for a thrown value. A non-VaultError is
 * recorded as INTERNAL_ERROR — a raw failure is still a denial the trail must
 * show. One derivation for both engine writers (`auditDenied`,
 * `auditCertRenewFailure`), so a row can never disagree with the other.
 *
 * @internal Engine seam, not part of the `@harpoc/core` public API.
 */
export function errorCodeOf(err: unknown): ErrorCode {
  return err instanceof VaultError ? err.code : ErrorCode.INTERNAL_ERROR;
}
