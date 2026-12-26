import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { expect } from "vitest";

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

/** An entry of a template's directory; one that is no regular file, a directory, has its name alone. */
interface TemplateFile {
  name: string;
  size?: number;
  sha256?: string;
}

/**
 * A vault at rest: its directory, and the files `initVault` and `destroy()` left there. Never copied
 * while an engine is open on it: what that engine committed can stand in the database's `-wal`
 * alone, and a copy takes the files one after the other.
 */
export interface VaultTemplate {
  readonly dir: string;
  readonly files: readonly TemplateFile[];
}

export const COPY_REFUSED =
  "loadSession() refused the vault template's copy: the template was built over 15 minutes ago, " +
  "or the copy's session file is missing, unreadable, malformed, another vault's or written " +
  "under another key store (HARPOC_SESSION_KEYSTORE), or its keys do not decrypt";

export function filesIn(dir: string): TemplateFile[] {
  return readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => (a.name < b.name ? -1 : 1))
    .map((entry) => {
      if (!entry.isFile()) return { name: entry.name };
      const bytes = readFileSync(join(dir, entry.name));
      return {
        name: entry.name,
        size: bytes.length,
        sha256: createHash("sha256").update(bytes).digest("hex"),
      };
    });
}

/**
 * For the `afterAll`: fails where a file of the template is not as it was built, and removes it.
 * `undefined` is a template never built: no row asked for one, or its build failed with an error of
 * its own.
 */
export function retireTemplate(template: VaultTemplate | undefined): void {
  if (template === undefined) return;
  try {
    const files = existsSync(template.dir) ? filesIn(template.dir) : [];
    expect(files, "the vault template was written to or removed").toEqual(template.files);
  } finally {
    rmSync(template.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}
