import { rmSync } from "node:fs";
import { expect } from "vitest";
import { treeChanges } from "./tree-listing.js";
import type { TreeListing } from "./tree-listing.js";

declare module "vitest" {
  interface TaskMeta {
    /**
     * The row's vault comes from a real `initVault`, not from a copy of the file's template: its
     * subject is `init`, `unlock`, `lock`, the password or the session, or it asserts on what copies
     * share.
     */
    ownVault?: boolean;
  }
}

/**
 * A vault at rest: its directory, and what `initVault` and `destroy()` left there. Never copied
 * while an engine is open on it: what that engine committed can stand in the database's `-wal`
 * alone, and a copy takes the files one after the other.
 */
export interface VaultTemplate {
  readonly dir: string;
  readonly listing: TreeListing;
}

export const COPY_REFUSED =
  "loadSession() refused the vault template's copy: the template was built over 15 minutes ago, " +
  "or the copy's session file is missing, unreadable, malformed, another vault's or written " +
  "under another key store (HARPOC_SESSION_KEYSTORE), or its keys do not decrypt";

/**
 * For the `afterAll`: fails where an entry of the template is not as it was built, and removes it.
 * `undefined` is a template never built: no row asked for one, or its build failed with an error of
 * its own.
 */
export function retireTemplate(template: VaultTemplate | undefined): void {
  if (template === undefined) return;
  try {
    expect(
      treeChanges(template.dir, template.listing),
      "the vault template was written to or removed",
    ).toEqual([]);
  } finally {
    rmSync(template.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}
