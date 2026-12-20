import { MAX_DATE_MILLIS, VaultError, isDateMillis } from "@harpoc/shared";

/** `INVALID_INPUT` for an `expiresAt` or a `ttlMs` that is no time a `Date` holds. */
export function notDateMillis(field: "expiresAt" | "ttlMs"): VaultError {
  return VaultError.invalidInput(
    `${field} must be a whole number of milliseconds from ${-MAX_DATE_MILLIS} to ${MAX_DATE_MILLIS}`,
  );
}

/**
 * Refuses an `expiresAt` that is present and no time a `Date` holds; `undefined` and `null` are
 * no expiry.
 */
export function assertExpiresAt(expiresAt: unknown): void {
  if (expiresAt !== undefined && expiresAt !== null && !isDateMillis(expiresAt)) {
    throw notDateMillis("expiresAt");
  }
}
