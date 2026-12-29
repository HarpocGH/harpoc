// What a client held to the hybrid groups on TLS 1.3 gets from a server that has not both: the
// alerts handshake_failure (40) and protocol_version (70), or, from one whose library knows no
// TLS 1.3, no alert but a hello of an older version, which the client ends itself (RFC 9846, E.1).
const REFUSAL_CODES: ReadonlySet<unknown> = new Set([
  "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
  "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
  "ERR_SSL_UNSUPPORTED_PROTOCOL",
]);

// Codes any failed handshake can carry: node gives the first where a write waited for the
// handshake, mysql2 writes the second over whatever code there was. The text tells: the alert's
// number, or OpenSSL's own for ERR_SSL_UNSUPPORTED_PROTOCOL.
const CODES_OF_ANY_FAILURE: ReadonlySet<unknown> = new Set(["EPROTO", "HANDSHAKE_SSL_ERROR"]);

const REFUSAL_NUMBER = /SSL alert number (?:40|70)\b|:error:0A000102:/;

/**
 * The shape of `err` itself, never of its causes. It cannot tell what the client asked for: without
 * the hybrid groups one gets the same shapes for other reasons, from a server that offers TLS 1.1
 * alone among them.
 */
export function isPqHandshakeRefusal(err: unknown): boolean {
  try {
    const failure = err as { code?: unknown; message?: unknown } | null | undefined;
    const code = failure?.code;
    if (REFUSAL_CODES.has(code)) return true;
    if (!CODES_OF_ANY_FAILURE.has(code)) return false;
    const text: unknown = failure?.message;
    return typeof text === "string" && REFUSAL_NUMBER.test(text);
  } catch {
    return false;
  }
}
