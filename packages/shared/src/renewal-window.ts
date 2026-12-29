import type { CertificateRecord } from "./types.js";

const DAY_MS = 86_400_000;
const SHORT_LIFETIME_MS = 10 * DAY_MS;

/**
 * How long before its end a certificate is due for renewal, in milliseconds: the stored
 * `renew_before_days`, but at most a third of the certificate's lifetime, half of one under ten
 * days (the shares of Let's Encrypt's integration guide). A record without a start or an end, or
 * whose end is not after its start, has no lifetime to share and keeps the stored window.
 *
 * The one judgement of the window: status, listing and scheduler would otherwise disagree about
 * when a certificate is due.
 */
export function renewalWindowMs(
  row: Pick<CertificateRecord, "not_before" | "not_after" | "renew_before_days">,
): number {
  const stored = row.renew_before_days * DAY_MS;
  if (row.not_before === null || row.not_after === null) return stored;
  const lifetime = row.not_after - row.not_before;
  if (!(lifetime > 0)) return stored;
  return Math.min(stored, lifetime < SHORT_LIFETIME_MS ? lifetime / 2 : lifetime / 3);
}
