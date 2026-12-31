import { HARPOC_VERSION } from "@harpoc/shared";

const OWN_FETCHES = new WeakSet<typeof fetch>();

/** For a `vaultFetch` that the client is handed as its `fetchImpl`, where it reads like an embedder's. */
export function markOwnFetch(made: typeof fetch): typeof fetch {
  OWN_FETCHES.add(made);
  return made;
}

/**
 * RFC 8555 § 6.1 has an ACME client send the header, and asks for the HTTP client's name beside its
 * own: an embedder's is not known here, and undici's version is read nowhere at run time.
 */
export function userAgentOver(fetchImpl: typeof fetch | undefined): string {
  const own = fetchImpl === undefined || OWN_FETCHES.has(fetchImpl);
  return own ? `harpoc/${HARPOC_VERSION} undici` : `harpoc/${HARPOC_VERSION}`;
}
