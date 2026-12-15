import { existsSync, readdirSync } from "node:fs";
import { cp } from "node:fs/promises";
import { basename, dirname, join } from "node:path";

/** What a package keeps of itself in the built tree, where it stands. */
const PACKAGE_ENTRIES = ["package.json", "dist", "node_modules", "build-stamp.json"];

/**
 * Copies the built tree a deployment runs out of a checkout `root` into `dest`: `deploy/`, the
 * root `node_modules`, and of every package that has a `dist` its `package.json`, `dist`,
 * `node_modules` and, the CLI's, `build-stamp.json`. That is all the CLI loads at run time: each
 * workspace package exports from its `dist`, third-party code and native addons lie under
 * `node_modules`, and the product reads beside its modules only the CLI's build stamp, the web
 * UI's `dist` and, on win32, the job wrapper's `dist/win32`. Under every `node_modules` each entry
 * whose name opens with a dot is left out but `.pnpm`: there tools keep the caches and temporary
 * files they write and delete while tests run (vite's `.vite-temp`, vitest's `.vite`), and pnpm
 * its `.bin` and metadata. Links are copied as they stand.
 */
export async function copyBuiltTree(root: string, dest: string): Promise<void> {
  const entries = ["deploy", "node_modules"];
  for (const pkg of readdirSync(join(root, "packages"), { withFileTypes: true })) {
    if (!pkg.isDirectory() || !existsSync(join(root, "packages", pkg.name, "dist"))) continue;
    for (const name of PACKAGE_ENTRIES) {
      const entry = join("packages", pkg.name, name);
      if (existsSync(join(root, entry))) entries.push(entry);
    }
  }
  for (const entry of entries) {
    await cp(join(root, entry), join(dest, entry), {
      recursive: true,
      verbatimSymlinks: true,
      filter: (source) =>
        !(
          basename(dirname(source)) === "node_modules" &&
          basename(source).startsWith(".") &&
          basename(source) !== ".pnpm"
        ),
    });
  }
}
