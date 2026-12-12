/** RFC 6749 § 4.1.2.1 and § 5.2, RFC 8628 § 3.5. */
export const OAUTH_ERROR_CODES: readonly string[] = Object.freeze([
  "invalid_request",
  "unauthorized_client",
  "access_denied",
  "unsupported_response_type",
  "invalid_scope",
  "server_error",
  "temporarily_unavailable",
  "invalid_client",
  "invalid_grant",
  "unsupported_grant_type",
  "authorization_pending",
  "slow_down",
  "expired_token",
]);

export function oauthErrorWord(value: unknown): string {
  return typeof value === "string" && OAUTH_ERROR_CODES.includes(value) ? value : "unknown error";
}

export function shownVerificationUri(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  return url.protocol === "https:" ? `https://${url.host}${url.pathname}${url.search}` : undefined;
}

const USER_CODE = /^[A-Za-z0-9-]{1,32}$/;

export function shownUserCode(value: unknown): string | undefined {
  return typeof value === "string" && USER_CODE.test(value) ? value : undefined;
}
