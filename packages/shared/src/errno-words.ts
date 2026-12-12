import { token } from "./error-text.js";
import type { TextPart } from "./error-text.js";
import { VaultError } from "./errors.js";

/**
 * libuv's errno names, node's dns codes and `UNKNOWN`, written out: shared imports no
 * `node:` module. Integration's monorepo-structure row holds the list equal to node's map.
 */
export const ERRNO_CODES: readonly string[] = Object.freeze([
  "E2BIG",
  "EACCES",
  "EADDRINUSE",
  "EADDRNOTAVAIL",
  "EAFNOSUPPORT",
  "EAGAIN",
  "EAI_ADDRFAMILY",
  "EAI_AGAIN",
  "EAI_BADFLAGS",
  "EAI_BADHINTS",
  "EAI_CANCELED",
  "EAI_FAIL",
  "EAI_FAMILY",
  "EAI_MEMORY",
  "EAI_NODATA",
  "EAI_NONAME",
  "EAI_OVERFLOW",
  "EAI_PROTOCOL",
  "EAI_SERVICE",
  "EAI_SOCKTYPE",
  "EALREADY",
  "EBADF",
  "EBUSY",
  "ECANCELED",
  "ECHARSET",
  "ECONNABORTED",
  "ECONNREFUSED",
  "ECONNRESET",
  "EDESTADDRREQ",
  "EEXIST",
  "EFAULT",
  "EFBIG",
  "EHOSTUNREACH",
  "EINTR",
  "EINVAL",
  "EIO",
  "EISCONN",
  "EISDIR",
  "ELOOP",
  "EMFILE",
  "EMSGSIZE",
  "ENAMETOOLONG",
  "ENETDOWN",
  "ENETUNREACH",
  "ENFILE",
  "ENOBUFS",
  "ENODEV",
  "ENOENT",
  "ENOMEM",
  "ENONET",
  "ENOPROTOOPT",
  "ENOSPC",
  "ENOSYS",
  "ENOTCONN",
  "ENOTDIR",
  "ENOTEMPTY",
  "ENOTSOCK",
  "ENOTSUP",
  "EOVERFLOW",
  "EPERM",
  "EPIPE",
  "EPROTO",
  "EPROTONOSUPPORT",
  "EPROTOTYPE",
  "ERANGE",
  "EROFS",
  "ESHUTDOWN",
  "ESPIPE",
  "ESRCH",
  "ETIMEDOUT",
  "ETXTBSY",
  "EXDEV",
  "UNKNOWN",
  "EOF",
  "ENXIO",
  "EMLINK",
  "EHOSTDOWN",
  "EREMOTEIO",
  "ENOTTY",
  "EFTYPE",
  "EILSEQ",
  "ESOCKTNOSUPPORT",
  "ENODATA",
  "EUNATCH",
  "ENOEXEC",
  "EFORMERR",
  "ESERVFAIL",
  "ENOTFOUND",
  "ENOTIMP",
  "EREFUSED",
  "EBADQUERY",
  "EBADNAME",
  "EBADFAMILY",
  "EBADRESP",
  "ETIMEOUT",
  "EFILE",
  "EDESTRUCTION",
  "EBADSTR",
  "EBADFLAGS",
  "ENONAME",
  "EBADHINTS",
  "ENOTINITIALIZED",
  "ELOADIPHLPAPI",
  "EADDRGETNETWORKPARAMS",
  "ECANCELLED",
]);

const LISTED: ReadonlySet<string> = new Set(ERRNO_CODES);

/** The codes undici's `lib/core/errors.js` (8.12.4) gives its errors. */
export const UNDICI_ERROR_CODES: readonly string[] = Object.freeze([
  "UND_ERR_ABORT",
  "UND_ERR_ABORTED",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_BPL_MISSING_UPSTREAM",
  "UND_ERR_CLOSED",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_DESTROYED",
  "UND_ERR_HEADERS_OVERFLOW",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_INFO",
  "UND_ERR_INVALID_ARG",
  "UND_ERR_INVALID_RETURN_VALUE",
  "UND_ERR_MAX_ORIGINS_REACHED",
  "UND_ERR_NOT_SUPPORTED",
  "UND_ERR_PRX_CONN",
  "UND_ERR_PRX_TLS",
  "UND_ERR_REDIRECT_MAX",
  "UND_ERR_REQ_CONTENT_LENGTH_MISMATCH",
  "UND_ERR_REQ_RETRY",
  "UND_ERR_RES_CONTENT_LENGTH_MISMATCH",
  "UND_ERR_RES_EXCEEDED_MAX_SIZE",
  "UND_ERR_RESPONSE",
  "UND_ERR_SOCKET",
  "UND_ERR_SOCKS5",
  "UND_ERR_WS_MESSAGE_SIZE_EXCEEDED",
]);

/** The certificate codes the vault names; a TLS library's other codes, `ERR_SSL_*` among them, are a peer's choice. */
export const CERTIFICATE_ERROR_CODES: readonly string[] = Object.freeze([
  "CERT_HAS_EXPIRED",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "ERR_TLS_CERT_ALTNAME_INVALID",
]);

const REMOTE_LISTED: ReadonlySet<string> = new Set([
  ...ERRNO_CODES,
  ...UNDICI_ERROR_CODES,
  ...CERTIFICATE_ERROR_CODES,
]);

export function errnoToken(code: unknown, other = "unknown error"): TextPart {
  return token(code, LISTED, other);
}

export function errnoOf(err: unknown): string | undefined {
  try {
    const code: unknown =
      typeof err === "object" && err !== null ? (err as { code?: unknown }).code : undefined;
    return typeof code === "string" && LISTED.has(code) ? code : undefined;
  } catch {
    return undefined;
  }
}

export function remoteCodeOf(
  failure: unknown,
  listed: ReadonlySet<string> = REMOTE_LISTED,
): string | undefined {
  try {
    const outer = failure as
      { code?: unknown; cause?: { code?: unknown } | null } | null | undefined;
    const code = outer?.cause?.code ?? outer?.code;
    return typeof code === "string" && listed.has(code) ? code : undefined;
  } catch {
    return undefined;
  }
}

function vaultMessage(err: unknown): string | undefined {
  try {
    if (!(err instanceof VaultError)) return undefined;
    const message: unknown = err.message;
    return typeof message === "string" ? message : undefined;
  } catch {
    return undefined;
  }
}

export function failureText(err: unknown, words: string): string {
  const message = vaultMessage(err);
  if (message !== undefined) return message;
  const code = errnoOf(err);
  return code === undefined ? words : `${words} (${code})`;
}
