const NODE_NEED =
  "Node.js 24.19 or later on the 24 line, or 26.15.1 or later, with OpenSSL 3.5 or later";

/** Whether a node's version, as `process.versions.node` gives it, lies in the manifests' `engines.node`, where semver admits no prerelease. */
export function inNodeRange(version: string): boolean {
  if (version.includes("-")) return false;
  const parts = version.split(".").map(Number);
  const major = parts[0] as number;
  const minor = parts[1] as number;
  const patch = parts[2] as number;
  if (major === 24) return minor >= 19;
  if (major === 26) return minor > 15 || (minor === 15 && patch >= 1);
  return major > 26;
}

export function hasOpenSsl35(version: string | undefined): boolean {
  if (version === undefined) return false;
  const parts = version.split(".").map(Number);
  const major = parts[0] as number;
  const minor = parts[1] as number;
  return major > 3 || (major === 3 && minor >= 5);
}

/** The line a binary prints before it exits 1, or null where the node will do. */
export function nodeRefusal(node: string, openssl: string | undefined): string | null {
  if (inNodeRange(node) && hasOpenSsl35(openssl)) return null;
  const library = openssl === undefined ? "without OpenSSL" : `with OpenSSL ${openssl}`;
  return `Error: Harpoc needs ${NODE_NEED}; this is v${node} ${library}\n`;
}
