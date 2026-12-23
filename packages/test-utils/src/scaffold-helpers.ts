/**
 * Shared test helpers for scaffold.test.ts files across all packages.
 * Test-time only: `@harpoc/test-utils` is a private, source-only package
 * with no build — consumers resolve this file straight from `src/`.
 */
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/** Resolve the package root directory from `import.meta.url` of the caller. */
export function getPkgRoot(importMetaUrl: string): string {
  return resolve(dirname(fileURLToPath(importMetaUrl)), "..");
}

/**
 * Assert that dist/index.js and dist/index.d.ts exist and contain valid ESM exports.
 * Optionally checks for a shebang line (CLI / MCP server executables).
 */
export function describeBuildOutput(distDir: string, options?: { shebang?: boolean }): void {
  describe("build output", () => {
    it("dist/index.js exists", () => {
      expect(existsSync(resolve(distDir, "index.js"))).toBe(true);
    });

    it("dist/index.d.ts exists", () => {
      expect(existsSync(resolve(distDir, "index.d.ts"))).toBe(true);
    });

    it("dist/index.js is valid ESM", () => {
      const content = readFileSync(resolve(distDir, "index.js"), "utf-8");
      expect(content).toMatch(/export\s*[{*]/);
    });

    it("dist/index.d.ts is valid ESM", () => {
      const content = readFileSync(resolve(distDir, "index.d.ts"), "utf-8");
      expect(content).toMatch(/export\s*[{*]/);
    });

    if (options?.shebang) {
      it("dist/index.js has shebang", () => {
        const content = readFileSync(resolve(distDir, "index.js"), "utf-8");
        expect(content.startsWith("#!/usr/bin/env node")).toBe(true);
      });
    }
  });
}

/** Assert that each import resolves from the calling package (cross-package wiring). */
export function describeCrossPackageImports(imports: Record<string, () => Promise<unknown>>): void {
  describe("cross-package imports", () => {
    for (const [specifier, load] of Object.entries(imports)) {
      // The first import of @harpoc/core loads native addons (better-sqlite3,
      // argon2) and large dependency graphs; under a fully parallel suite run
      // that regularly exceeds the 5 s default timeout.
      it(`can import ${specifier}`, { timeout: 30_000 }, async () => {
        const mod = await load();
        expect(mod).toBeDefined();
      });
    }
  });
}

/** Assert that each dep is declared as `workspace:*` in the package's dependencies. */
export function describeWorkspaceDeps(pkgRoot: string, deps: string[]): void {
  describe("workspace dependencies", () => {
    for (const dep of deps) {
      it(`declares ${dep} as workspace:*`, () => {
        const raw = readFileSync(resolve(pkgRoot, "package.json"), "utf-8");
        const pkgJson = JSON.parse(raw) as Record<string, unknown>;
        expect(pkgJson.dependencies).toBeDefined();
        const dependencies = pkgJson.dependencies as Record<string, string>;
        expect(dependencies[dep]).toBe("workspace:*");
      });
    }

    it("pins the complete workspace dependency inventory", () => {
      const pkg = JSON.parse(readFileSync(resolve(pkgRoot, "package.json"), "utf-8")) as {
        dependencies?: Record<string, string>;
      };
      const actual = Object.entries(pkg.dependencies ?? {})
        .filter(([, version]) => version.startsWith("workspace:"))
        .map(([name]) => name)
        .sort();
      expect(actual).toEqual([...deps].sort());
    });
  });
}

/** What the confinement resolve hook writes to fd 2, once per forbidden specifier it resolves. */
export const FORBIDDEN_MODULE_MARKER = "FORBIDDEN_MODULE_RESOLVED";

/** The resolve hook itself, as a `data:` module URL for `node:module`'s `register`. */
function resolveTripwireHookUrl(forbidden: readonly string[]): string {
  const hook =
    'import { writeSync } from "node:fs";\n' +
    `const FORBIDDEN = ${JSON.stringify(forbidden)};\n` +
    "export async function resolve(specifier, context, nextResolve) {\n" +
    '  if (FORBIDDEN.some((pattern) => specifier === pattern || specifier.startsWith(pattern + "/"))) {\n' +
    `    writeSync(2, "${FORBIDDEN_MODULE_MARKER} " + specifier + "\\n");\n` +
    "  }\n" +
    "  return nextResolve(specifier, context);\n" +
    "}\n";
  return `data:text/javascript,${encodeURIComponent(hook)}`;
}

/**
 * The same tripwire as a `node --import <url>` preload, for a spawned binary
 * that must stay its own entry (`process.argv[1]` — `harpoc-mcp`'s direct-run
 * guard): every forbidden specifier the process resolves writes
 * {@link FORBIDDEN_MODULE_MARKER} to its stderr.
 */
export function resolveTripwireImportUrl(forbidden: readonly string[]): string {
  const register = `import { register } from "node:module";\nregister(${JSON.stringify(resolveTripwireHookUrl(forbidden))});\n`;
  return `data:text/javascript,${encodeURIComponent(register)}`;
}

/**
 * A `node --import <url>` preload that gives the process the version of another
 * node and, with `withoutZstd`, takes `createZstdDecompress` from `node:zlib`,
 * which undici 8 binds as it loads and node 22.0 to 22.14 and 23.0 to 23.7 do
 * not have. The syntax and every other API stay the running node's.
 */
export function nodeVersionImportUrl(
  version: string,
  options: { withoutZstd?: boolean } = {},
): string {
  const source =
    'import zlib from "node:zlib";\n' +
    (options.withoutZstd === true ? "delete zlib.createZstdDecompress;\n" : "") +
    `Object.defineProperty(process, "version", { value: ${JSON.stringify(`v${version}`)} });\n` +
    'Object.defineProperty(process, "versions", {\n' +
    `  value: { ...process.versions, node: ${JSON.stringify(version)} },\n` +
    "});\n";
  return `data:text/javascript,${encodeURIComponent(source)}`;
}

/**
 * A `node --import <url>` preload that puts `prelude` before the source of the
 * ES module whose URL ends in `urlSuffix`, so that it runs as that module loads.
 */
export function modulePreludeImportUrl(urlSuffix: string, prelude: string): string {
  const source =
    'import { registerHooks } from "node:module";\n' +
    "registerHooks({\n" +
    "  load(url, context, nextLoad) {\n" +
    "    const loaded = nextLoad(url, context);\n" +
    `    if (!url.endsWith(${JSON.stringify(urlSuffix)})) return loaded;\n` +
    `    const source = ${JSON.stringify(`${prelude}\n`)} + Buffer.from(loaded.source).toString("utf8");\n` +
    "    return { ...loaded, source };\n" +
    "  },\n" +
    "});\n";
  return `data:text/javascript,${encodeURIComponent(source)}`;
}

/**
 * Assert that importing `entryUrl` in a fresh Node process never resolves a
 * `forbidden` package (exact specifier or a subpath of it — dependency
 * confinement, thesis §5.2). A module-customization resolve hook acts as the
 * tripwire, writing markers straight to fd 2 (`writeSync`, so a fast exit
 * cannot lose them); a control case imports `control` to prove the tripwire
 * actually trips.
 */
export function describeRuntimeDependencyConfinement(options: {
  entryUrl: string;
  cwd: string;
  forbidden: string[];
  control: string;
}): void {
  const MARKER = FORBIDDEN_MODULE_MARKER;
  const hookUrl = resolveTripwireHookUrl(options.forbidden);

  function runWithTripwire(body: string): Promise<{ exitCode: number | null; stderr: string }> {
    const script = [
      'import { register } from "node:module";',
      `register(${JSON.stringify(hookUrl)});`,
      body,
    ].join("\n");
    return new Promise((resolveRun, rejectRun) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
        cwd: options.cwd,
        stdio: ["ignore", "ignore", "pipe"],
        windowsHide: true,
      });
      let stderr = "";
      child.stderr?.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
      });
      child.on("error", rejectRun);
      child.on("close", (code) => resolveRun({ exitCode: code, stderr }));
    });
  }

  describe("runtime dependency confinement (thesis §5.2)", () => {
    it("importing the package resolves no confined module", { timeout: 30_000 }, async () => {
      const result = await runWithTripwire(`await import(${JSON.stringify(options.entryUrl)});`);
      expect(result.stderr).not.toContain(MARKER);
      expect(result.exitCode).toBe(0);
    });

    it("control: the tripwire detects a confined import", { timeout: 30_000 }, async () => {
      const result = await runWithTripwire(`await import(${JSON.stringify(options.control)});`);
      expect(result.exitCode).toBe(0);
      expect(result.stderr).toContain(MARKER);
    });
  });
}
