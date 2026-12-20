/** The latest time a `Date` holds, in milliseconds from 1970; its negation is the earliest. */
export const MAX_DATE_MILLIS = 8_640_000_000_000_000;

/**
 * Whether a value is a time a `Date` holds: a whole number of milliseconds from
 * `-MAX_DATE_MILLIS` to `MAX_DATE_MILLIS`. The engine's doors judge every expiry and token
 * lifetime a caller hands in by it, and REST's `expires_at` fields end at the same bound.
 */
export function isDateMillis(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= -MAX_DATE_MILLIS &&
    value <= MAX_DATE_MILLIS
  );
}
