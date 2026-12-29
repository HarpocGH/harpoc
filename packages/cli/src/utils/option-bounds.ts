/**
 * The bounds every numeric option naming a TCP port or a renewal lead shares —
 * one declaration for the cert commands, `server start` and `oauth connect`;
 * the engine and the manager re-check each value. The
 * egress proxy's default port is declared beside them, once for `server start
 * --proxy-port` and `proxy env --proxy-port`.
 */
export const MIN_PORT = 1;
export const MAX_PORT = 65_535;
export const MIN_RENEW_BEFORE_DAYS = 1;
export const MAX_RENEW_BEFORE_DAYS = 365;
export const RENEW_BEFORE_DAYS_DESCRIPTION =
  "Renewal window in days; at most a third of the certificate's lifetime counts, half if it lives under ten days";
export const DEFAULT_PROXY_PORT = 3128;

/**
 * `proxy ca init --days`, the Harpoc CA's lifetime: the
 * name-constrained CA 1–3650 days, 3650 by default; the unconstrained fallback 1–30, 7 by default,
 * its cap cert-manager's own (`createCa` enforces it too). Refused over the cap, never clamped.
 * `--classical`: the primary's mode decides the cap, and the default where the cap is lower.
 */
export { MAX_UNCONSTRAINED_CA_DAYS } from "@harpoc/cert-manager";
export const MIN_CA_DAYS = 1;
export const MAX_CA_DAYS = 3650;
export const DEFAULT_CA_DAYS = 3650;
export const DEFAULT_CLASSICAL_CA_DAYS = 365;
export const DEFAULT_UNCONSTRAINED_CA_DAYS = 7;

/**
 * `server start --backup-interval` in minutes and `--backup-keep` in copies: refused outside the
 * range, never clamped.
 */
export const MIN_BACKUP_INTERVAL_MINUTES = 5;
export const MAX_BACKUP_INTERVAL_MINUTES = 10_080;
export const DEFAULT_BACKUP_INTERVAL_MINUTES = 1_440;
export const MIN_BACKUP_KEEP = 1;
export const MAX_BACKUP_KEEP = 365;
export const DEFAULT_BACKUP_KEEP = 7;

/**
 * `server start --proxy-head-timeout` and `--proxy-idle-timeout` in seconds, the egress proxy's two
 * upstream limits: refused outside the range, never clamped; without the option the proxy keeps
 * its own default.
 */
export const MIN_PROXY_TIMEOUT_SECONDS = 1;
export const MAX_PROXY_TIMEOUT_SECONDS = 3_600;

/**
 * `server start --proxy-trust-uid`'s uid: root's 0 and the kernel's `(uid_t)-1`, 4294967295, are
 * no consumer's.
 */
export const MIN_TRUST_UID = 1;
export const MAX_TRUST_UID = 4_294_967_294;

/**
 * `server start --proxy-pass-connect`'s `tunnels` (the agent's open blind tunnels at most) and
 * `rate` (its pass bucket, a minute): refused outside the range, never clamped; without the key the
 * proxy keeps its own default.
 */
export const MIN_PASS_TUNNELS = 1;
export const MAX_PASS_TUNNELS = 256;
export const MIN_PASS_RATE = 1;
export const MAX_PASS_RATE = 1_200;
