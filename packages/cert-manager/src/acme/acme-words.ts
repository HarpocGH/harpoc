const ACME_ERROR_PREFIX = "urn:ietf:params:acme:error:";

/**
 * RFC 8555 § 6.7, and the IANA registry's types an RFC defines: RFC 8739,
 * RFC 9115, RFC 9799, RFC 9773.
 */
export const ACME_ERROR_TYPES: readonly string[] = Object.freeze(
  [
    "accountDoesNotExist",
    "alreadyRevoked",
    "badCSR",
    "badNonce",
    "badPublicKey",
    "badRevocationReason",
    "badSignatureAlgorithm",
    "caa",
    "compound",
    "connection",
    "dns",
    "externalAccountRequired",
    "incorrectResponse",
    "invalidContact",
    "malformed",
    "orderNotReady",
    "rateLimited",
    "rejectedIdentifier",
    "serverInternal",
    "tls",
    "unauthorized",
    "unsupportedContact",
    "unsupportedIdentifier",
    "userActionRequired",
    "autoRenewalCanceled",
    "autoRenewalExpired",
    "autoRenewalCancellationInvalid",
    "autoRenewalRevocationNotSupported",
    "unknownDelegation",
    "onionCAARequired",
    "alreadyReplaced",
  ].map((name) => `${ACME_ERROR_PREFIX}${name}`),
);

/** RFC 8555 § 7.1.3. */
export const ACME_ORDER_STATES: readonly string[] = Object.freeze([
  "pending",
  "ready",
  "processing",
  "valid",
  "invalid",
]);

export function acmeProblemWord(type: unknown): string {
  return typeof type === "string" && ACME_ERROR_TYPES.includes(type) ? type : "unknown problem";
}

export function acmeOrderStatusWord(status: unknown): string {
  return typeof status === "string" && ACME_ORDER_STATES.includes(status)
    ? status
    : "unknown status";
}
