import { VaultError, isPlainUpstreamHost } from "@harpoc/shared";

export const LETS_ENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory";
export const LETS_ENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory";

/* ACME URLs address orders, authorizations and challenges by unguessable token, so a
 * rejection names at most the origin, and that only of the operator's own directory
 * URL: every other ACME URL was named by a server, and a rejection names its role. */

/** The operator's configured or pinned directory URL. */
export function validateDirectoryUrl(url: string): void {
  const refused = refusedUrl(url);
  if (refused !== undefined) {
    throw VaultError.certAcmeFailed(
      `URL must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only): ${originOf(refused)}`,
    );
  }
}

export function validateAcmeUrl(url: string, role = "URL"): void {
  if (refusedUrl(url) !== undefined) {
    throw VaultError.certAcmeFailed(
      `${role} must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only)`,
    );
  }
}

/**
 * Any URL but the directory's own. Under an `https:` directory plain HTTP, allowed on a loopback
 * address alone, would name a port of the vault host itself, at which an answer could aim a signed
 * request.
 */
export function validateUrlUnder(directoryUrl: string, url: string, role: string): void {
  if (parsedUrl(url).protocol !== "https:" && parsedUrl(directoryUrl).protocol === "https:") {
    throw VaultError.certAcmeFailed(
      `${role} must use HTTPS (plain HTTP is allowed under a plain HTTP directory only)`,
    );
  }
  validateAcmeUrl(url, role);
}

function parsedUrl(url: string): URL {
  try {
    return new URL(url);
  } catch {
    throw VaultError.certAcmeFailed("URL is not parseable");
  }
}

function refusedUrl(url: string): URL | undefined {
  const parsed = parsedUrl(url);
  if (parsed.protocol === "https:") return undefined;
  // The name `localhost` is left out: the client pins no address, so it would
  // dial whatever the system answers for the name.
  if (parsed.protocol === "http:" && isPlainUpstreamHost(parsed.hostname)) return undefined;
  return parsed;
}

function originOf(url: URL): string {
  return url.origin === "null" ? `${url.protocol}//${url.host}` : url.origin;
}
