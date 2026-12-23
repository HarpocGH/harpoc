const NODE_NEED = "Node.js 22.19 or later on the 22 line, or 24 or later";

/** Whether a node's version, as `process.versions.node` gives it, lies in the manifests' `engines.node`. */
export function inNodeRange(version: string): boolean {
  const parts = version.split(".").map(Number);
  const major = parts[0] as number;
  const minor = parts[1] as number;
  return major >= 24 || (major === 22 && minor >= 19);
}

export function loadRefusal(version: string): string {
  return `Error: Harpoc needs ${NODE_NEED}; it does not load on ${version}\n`;
}

export function rangeWarning(version: string): string {
  return `Warning: Harpoc needs ${NODE_NEED}; it runs on ${version} unsupported\n`;
}
