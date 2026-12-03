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
