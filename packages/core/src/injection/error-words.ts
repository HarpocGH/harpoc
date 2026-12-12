import * as dns from "node:dns";
import { constants } from "node:os";
import { getSystemErrorMap } from "node:util";
import type { TextPart, VaultText } from "@harpoc/shared";
import {
  CERTIFICATE_ERROR_CODES,
  UNDICI_ERROR_CODES,
  remoteCodeOf,
  token,
  vaultText,
} from "@harpoc/shared";

/** The error codes of the local system: libuv's errno names, node's dns codes, and `UNKNOWN`. */
export const LOCAL_ERROR_CODES: ReadonlySet<string> = new Set([
  ...[...getSystemErrorMap().values()].map(([name]) => name),
  ...Object.values(dns as Record<string, unknown>).filter(
    (value): value is string => typeof value === "string",
  ),
  "UNKNOWN",
]);

/** The codes a failure a remote side causes is named by: the local ones, undici's and the certificate codes. */
export const REMOTE_ERROR_CODES: ReadonlySet<string> = new Set([
  ...LOCAL_ERROR_CODES,
  ...UNDICI_ERROR_CODES,
  ...CERTIFICATE_ERROR_CODES,
]);

const PLATFORMS: Record<NodeJS.Platform, true> = {
  aix: true,
  android: true,
  cygwin: true,
  darwin: true,
  freebsd: true,
  haiku: true,
  linux: true,
  netbsd: true,
  openbsd: true,
  sunos: true,
  win32: true,
};

export const PLATFORM_WORDS: readonly string[] = Object.freeze(Object.keys(PLATFORMS));

export const SIGNAL_WORDS: ReadonlySet<string> = new Set(Object.keys(constants.signals));

export function errnoToken(code: unknown, other = "unknown error"): TextPart {
  return token(code, LOCAL_ERROR_CODES, other);
}

/** The code of a failed request: on its `cause` where node's fetch puts it, else on the failure. */
export function remoteErrorToken(failure: unknown, other = "unknown error"): TextPart {
  return token(remoteCodeOf(failure, REMOTE_ERROR_CODES), REMOTE_ERROR_CODES, other);
}

const REMOTE_ENDPOINTS = {
  "token endpoint": vaultText`token endpoint`,
  "device authorization endpoint": vaultText`device authorization endpoint`,
};

export type RemoteEndpoint = keyof typeof REMOTE_ENDPOINTS;

/** A POST that `fetch` failed: its timeout, or the remote code the failure carries. */
export function unreachedEndpoint(endpoint: RemoteEndpoint, failure: unknown): VaultText {
  const name = REMOTE_ENDPOINTS[endpoint];
  if ((failure as { name?: unknown } | null | undefined)?.name === "TimeoutError") {
    return vaultText`the ${name} could not be reached (timeout)`;
  }
  return vaultText`the ${name} could not be reached (${remoteErrorToken(failure)})`;
}
