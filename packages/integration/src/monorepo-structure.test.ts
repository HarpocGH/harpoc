import * as dns from "node:dns";
import { existsSync, globSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { builtinModules } from "node:module";
import { basename, dirname, posix, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { getSystemErrorMap } from "node:util";
import { minVersion, satisfies, subset } from "semver";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { configDefaults } from "vitest/config";
import { ERRNO_CODES } from "@harpoc/shared";
import { describeBuildOutput, getPkgRoot } from "@harpoc/test-utils";

const pkgRoot = getPkgRoot(import.meta.url);
const monorepoRoot = resolve(pkgRoot, "..", "..");
const sharedDistDir = resolve(monorepoRoot, "packages", "shared", "dist");
const sharedSrcDir = resolve(monorepoRoot, "packages", "shared", "src");

const WORKSPACE = readdirSync(resolve(monorepoRoot, "packages"), { withFileTypes: true })
  .filter(
    (e) => e.isDirectory() && existsSync(resolve(monorepoRoot, "packages", e.name, "package.json")),
  )
  .map((e) => e.name)
  .sort();
/** Workspace packages that do not ship a built `dist` library entry, and why. */
const NOT_A_DIST_LIBRARY: Record<string, string> = {
  benchmarks: "the benchmark scripts, no entry",
  e2e: "the thesis harness, run by test:e2e",
  integration: "tests only",
  "test-utils": "source-only — exports ./src/index.ts",
  "web-ui": "a vite SPA served by rest-api — exports only ./package.json",
};
/** Dist libraries whose `exports["."]` is not `dist/index` — the entry's basename, and why. */
const LIBRARY_ENTRY: Record<string, { entry: string; reason: string }> = {
  cli: {
    entry: "lib",
    reason: "dist/index.js is the harpoc binary: importing it runs the program",
  },
  "mcp-server": {
    entry: "lib",
    reason: "dist/index.js is the harpoc-mcp binary, whose static graph must not load the engine",
  },
};
const PACKAGES = WORKSPACE.filter((p) => !Object.hasOwn(NOT_A_DIST_LIBRARY, p));
/** The root manifest and every workspace package's, relative to the monorepo root. */
const MANIFESTS = ["package.json", ...WORKSPACE.map((p) => `packages/${p}/package.json`)];

function ciTestEnvNames(yaml: string): string[] {
  const lines = yaml.split(/\r?\n/);
  const names = new Set<string>();
  let step: string[] = [];
  const flush = (): void => {
    if (step.some((l) => !/^\s*#/.test(l) && /\bpnpm test\b/.test(l))) {
      let envIndent = -1;
      for (const l of step) {
        const env = /^(\s*)env:\s*$/.exec(l);
        if (env) {
          envIndent = (env[1] ?? "").length;
          continue;
        }
        if (envIndent < 0 || /^\s*#/.test(l)) continue;
        const key = /^(\s*)([A-Z][A-Z0-9_]*):/.exec(l);
        if (key && (key[1] ?? "").length > envIndent) names.add(key[2] as string);
        else envIndent = -1;
      }
    }
    step = [];
  };
  for (const l of lines) {
    if (/^\s+- (name|run|uses):/.test(l)) flush();
    step.push(l);
  }
  flush();
  for (const l of lines) {
    const exported = /echo\s+"?([A-Z][A-Z0-9_]*)=.*>>\s*"?\$\{?GITHUB_ENV\}?"?/.exec(l);
    if (exported) names.add(exported[1] as string);
  }
  return [...names].sort();
}

/**
 * The indented lines under one top-level key of a YAML file, comments and blank
 * lines dropped — read as lines, the way ciTestEnvNames reads ci.yml; a key
 * that is absent (or written in flow style) reads as an empty block.
 */
function yamlBlock(yaml: string, key: string): string[] {
  const lines = yaml.split(/\r?\n/);
  const start = lines.indexOf(`${key}:`);
  if (start < 0) return [];
  const block: string[] = [];
  for (const l of lines.slice(start + 1)) {
    if (/^\s*(#.*)?$/.test(l)) continue;
    if (!/^\s/.test(l)) break;
    block.push(l);
  }
  return block;
}

const EXACT_VERSION = /^(\d+)\.(\d+)\.(\d+)$/;

/** Whether an exact `x.y.z` lies inside the caret range `^a.b.c` of a major above 0. */
function insideCaret(version: string, range: string): boolean {
  const v = EXACT_VERSION.exec(version)?.slice(1).map(Number);
  const floor = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(range)?.slice(1).map(Number);
  if (!v || !floor || floor[0] === 0) return false;
  const [major, minor, patch] = v as [number, number, number];
  const [fMajor, fMinor, fPatch] = floor as [number, number, number];
  return major === fMajor && (minor > fMinor || (minor === fMinor && patch >= fPatch));
}

/** The index just past the literal that opens at `from` and closes with `quote` (in a template, just past a `${` too), skipping escaped characters and a `/` inside a regular expression's `[…]`; an unclosed string or regular expression ends at its line's end. */
function literalEnd(source: string, from: number, quote: string): number {
  let inClass = false;
  for (let at = from + 1; at < source.length; at++) {
    const c = source.charAt(at);
    if (c === "\\") at++;
    else if (quote === "`" && c === "$" && source.charAt(at + 1) === "{") return at + 2;
    else if (quote === "/" && (c === "[" || c === "]")) inClass = c === "[";
    else if (c === quote && !inClass) return at + 1;
    else if (c === "\n" && quote !== "`") return at;
  }
  return source.length;
}

/** A TypeScript source without its comments (`uncommented`) and, in `code`, also without the text of its string, template and regular-expression literals — a template's `${…}` stays code, and a `/` opens a regular expression only after an operator other than a postfix `++` or `--`, an opening bracket, a brace, a comma, a semicolon or a keyword that is not a property's name, and is division after anything else. */
function stripSource(source: string): { code: string; uncommented: string } {
  const regexMayOpen =
    /(?:^|[(,=:[!&|?{};*%<>~^]|(?<!\+)\+|(?<!-)-|(?<![.$])\b(?:return|typeof|case|do|else|in|of|new|delete|void|throw|instanceof|yield|await))\s*$/;
  const templates: number[] = [];
  let code = "";
  let uncommented = "";
  let at = 0;
  while (at < source.length) {
    const c = source.charAt(at);
    const two = source.slice(at, at + 2);
    if (two === "//" || two === "/*") {
      const ends = source.indexOf(two === "//" ? "\n" : "*/", at + 2);
      at = ends < 0 ? source.length : two === "//" ? ends : ends + 2;
      code += " ";
      uncommented += " ";
    } else if (
      c === '"' ||
      c === "'" ||
      c === "`" ||
      (c === "}" && templates.at(-1) === 0) ||
      (c === "/" && regexMayOpen.test(code))
    ) {
      if (c === "}") templates.pop();
      const quote = c === "}" ? "`" : c;
      const end = literalEnd(source, at, quote);
      const interpolates = quote === "`" && source.slice(end - 2, end) === "${";
      if (interpolates) templates.push(0);
      code += quote === "`" ? `${c}${interpolates ? "${" : "`"}` : '""';
      uncommented += source.slice(at, end);
      at = end;
    } else {
      if (templates.length > 0 && (c === "{" || c === "}")) {
        templates[templates.length - 1] = (templates.at(-1) ?? 0) + (c === "{" ? 1 : -1);
      }
      code += c;
      uncommented += c;
      at++;
    }
  }
  return { code, uncommented };
}

const NODE_ONLY_GLOBALS = [
  "Buffer",
  "process",
  "__dirname",
  "__filename",
  "setImmediate",
  "global",
] as const;

const CREDENTIAL_NEEDLE_NAMES = [
  "ACCESS_TOKEN",
  "ACCESS_TOKEN_PREFIX",
  "ACCESS_TOKEN_VALUE",
  "AC_CLIENT_SECRET",
  "ALPHA_SECRET",
  "API_KEY_VALUE",
  "ARMOR_MARKER",
  "ARM_PASSWORD",
  "AUTH_PASSWORD",
  "B64",
  "BACKSLASH_CREDENTIAL",
  "BACKSLASH_CREDENTIAL_TAIL",
  "BACKSLASH_LITERAL",
  "BASIC",
  "BEARERISH",
  "BEARER_ACCESS_TOKEN",
  "BEARER_JWT_PREFIX",
  "BEARER_TOKEN",
  "BETA_SECRET",
  "BRIDGE_AMBIENT_TOKEN",
  "BRIDGE_FILE_TOKEN",
  "CAP_CREDENTIAL_TAIL",
  "CA_KEY_BODY",
  "CC_ACCESS_TOKEN",
  "CC_CLIENT_SECRET",
  "CLIENT_SECRET",
  "CREDENTIAL",
  "CREDENTIAL_PATTERN_TOKEN",
  "DB_COUNTERPART_PASSWORD",
  "DB_PASSWORD",
  "DB_SECRET_FRAGMENT",
  "DB_USERNAME",
  "DESCENT_GATE_SECRET",
  "DESCENT_GATE_SECRET_TAIL",
  "DUPLICATE_SECRET_VALUE",
  "ECHOED_CREDENTIAL",
  "ENTERED_VALUE",
  "ESCAPE_LETTER_TOKEN",
  "ESCAPE_UNIT_TOKEN",
  "EXPIRED_SECRET_VALUE",
  "FLAT_PASS_SECRET",
  "FLOOR_USERNAME",
  "FORM_CREATE_VALUE",
  "FORM_POSTED_VALUE",
  "FORM_ROTATE_VALUE",
  "GIT_TOKEN",
  "GIT_USERNAME",
  "HEADER_ECHO_TOKEN",
  "HEAD_REQUEST_TOKEN",
  "HEX",
  "HIDDEN_VALUE",
  "IGNORED_PASSWORD",
  "IGNORED_SECRET",
  "JWT_PREFIX",
  "KEY_AUTHORIZATION",
  "KEY_B64",
  "KEY_HEX",
  "KEY_MARKER",
  "KEY_POSITION_CREDENTIAL",
  "KEY_POSITION_CREDENTIAL_TAIL",
  "LAUNCHER_PASSWORD",
  "LITERAL_TOKEN",
  "LOGIN_PASSWORD",
  "LOGON_PASSWORD",
  "LONGER_VALUE",
  "MCP_CC_ACCESS_TOKEN",
  "MCP_CC_CLIENT_SECRET",
  "MCP_USE_SECRET",
  "MINTED_TOKEN",
  "MULTIBYTE_NEEDLE",
  "MY_CLIENT_SECRET",
  "NEEDLE",
  "NON_ASCII_CREDENTIAL_PREFIX",
  "NON_ASCII_ESCAPE_FRAGMENT",
  "NOTES_ONLY_TOKEN",
  "NO_USE_TOKEN",
  "OAUTH_CLIENT_SECRET",
  "OAUTH_TOKEN",
  "PARSE_DEPTH_CREDENTIAL",
  "PARSE_DEPTH_CREDENTIAL_TAIL",
  "PASSWORD_HALF",
  "PASSWORD_NEEDLE",
  "PASSWORD_WITH_AT",
  "PASTED_TOKEN",
  "PEM_ARMOR",
  "PEM_KEY_BODY",
  "PHP_CREDENTIAL_PREFIX",
  "PHP_ESCAPED_CREDENTIAL",
  "PLAINTEXT",
  "PLAIN_CRED",
  "PLAIN_SECRET",
  "PLAIN_VALUE",
  "PRIVATE_KEY_ARMOR",
  "PROC_SECRET",
  "PROMPT_CLIENT_SECRET",
  "PROMPT_CREATE_VALUE",
  "PROMPT_ROTATE_VALUE",
  "PROTO_SIBLING_CREDENTIAL_TAIL",
  "PUSH_TOKEN",
  "QUERY_TOKEN",
  "QUOTE_CREDENTIAL_TAIL",
  "REFRESHED_ACCESS_TOKEN",
  "REFRESH_TOKEN",
  "REFRESH_TOKEN_VALUE",
  "REFUSED_LAUNCH_TOKEN_PART",
  "REFUSED_TOKEN",
  "REGISTRY_PASSWORD",
  "REGISTRY_USER",
  "REMOVED_FLAG_TOKEN",
  "REPEATED_TOKEN",
  "REVOKED_SECRET_VALUE",
  "ROTATED_SECRET",
  "SANITIZATION_SECRET_PREFIX",
  "SECOND_CREDENTIAL",
  "SECRET",
  "SECRET_TOKEN",
  "SECRET_VALUE",
  "SEEDED_ACCESS_TOKEN",
  "SEEDED_REFRESH_TOKEN",
  "SENTINEL",
  "SHORT_USERNAME",
  "STORED_PASSPHRASE",
  "SUPERSEDED_TOKEN",
  "TARGET_VALUE",
  "TEMP_PATH_CREDENTIAL",
  "TOKEN",
  "TOKENLESS_AMBIENT_TOKEN",
  "TOKEN_FILE_PREFIX",
  "TOKEN_FRAGMENT",
  "TYPED_PASSPHRASE",
  "TYPED_PASSWORD",
  "TYPED_PREFIX",
  "TYPED_VALUE",
  "UNICODE_ESCAPE_CREDENTIAL",
  "URL_CREDENTIAL",
  "URL_PASSWORD",
  "USER",
  "USERINFO_PASSWORD",
  "VALUE",
  "VALUE_BEFORE_LF",
  "WRONG_PASSPHRASE",
  "WRONG_PASSWORD_PREFIX",
] as const;
const EXPECT_ABSENT_MESSAGE =
  "use expectAbsent from @harpoc/test-utils: a failing not.toContain prints both operands";
const CALLED_TIMES_MESSAGE =
  "use toHaveBeenCalledTimes(0): a failing not.toHaveBeenCalled prints every call's arguments";
const WATCH_UNHANDLED_MESSAGE =
  "use watchUnhandled or unhandledDuring from @harpoc/test-utils, which hear both events, and check both lists";
const SYNC_SPAWN_TIMEOUT_MESSAGE =
  "give a synchronous spawn a timeout in the call itself, no shorter than the limit of any row that reaches it, and killSignal SIGKILL: it blocks the worker, so no limit of vitest's ends it";

describe("shared", () => {
  describeBuildOutput(sharedDistDir);
});

describe("monorepo structure", () => {
  for (const pkg of PACKAGES) {
    describe(pkg, () => {
      let pkgJson: Record<string, unknown>;

      beforeAll(() => {
        const raw = readFileSync(resolve(monorepoRoot, "packages", pkg, "package.json"), "utf-8");
        pkgJson = JSON.parse(raw) as Record<string, unknown>;
      });

      it('has "type": "module"', () => {
        expect(pkgJson.type).toBe("module");
      });

      it("has correct exports field", () => {
        expect(pkgJson.exports).toBeDefined();
        const exports = pkgJson.exports as Record<string, Record<string, string>>;
        expect(exports["."]).toBeDefined();
        const entry = exports["."] as Record<string, string>;
        const base = LIBRARY_ENTRY[pkg]?.entry ?? "index";
        expect(entry.types).toBe(`./dist/${base}.d.ts`);
        expect(entry.import).toBe(`./dist/${base}.js`);
      });

      it('has "build" script', () => {
        expect(pkgJson.scripts).toBeDefined();
        const scripts = pkgJson.scripts as Record<string, string>;
        expect(scripts.build).toBeDefined();
      });

      it('has "test" script', () => {
        expect(pkgJson.scripts).toBeDefined();
        const scripts = pkgJson.scripts as Record<string, string>;
        expect(scripts.test).toBeDefined();
      });
    });
  }

  it("every exemption names a workspace package", () => {
    const exempted = [...Object.keys(NOT_A_DIST_LIBRARY), ...Object.keys(LIBRARY_ENTRY)];
    expect(exempted.filter((p) => !WORKSPACE.includes(p))).toEqual([]);
  });

  it.each(Object.keys(NOT_A_DIST_LIBRARY))('%s has "type": "module"', (pkg) => {
    const raw = readFileSync(resolve(monorepoRoot, "packages", pkg, "package.json"), "utf-8");
    expect((JSON.parse(raw) as Record<string, unknown>).type).toBe("module");
  });
});

describe("bin entries", () => {
  it('cli declares "harpoc" bin', () => {
    const raw = readFileSync(resolve(monorepoRoot, "packages", "cli", "package.json"), "utf-8");
    const pkgJson = JSON.parse(raw) as Record<string, unknown>;
    expect(pkgJson.bin).toBeDefined();
    const bin = pkgJson.bin as Record<string, string>;
    expect(bin.harpoc).toBe("./dist/index.js");
  });

  it('mcp-server declares "harpoc-mcp" bin', () => {
    const raw = readFileSync(
      resolve(monorepoRoot, "packages", "mcp-server", "package.json"),
      "utf-8",
    );
    const pkgJson = JSON.parse(raw) as Record<string, unknown>;
    expect(pkgJson.bin).toBeDefined();
    const bin = pkgJson.bin as Record<string, string>;
    expect(bin["harpoc-mcp"]).toBe("./dist/index.js");
  });

  it("importing @harpoc/cli loads its library entry, the four helpers alone, and runs no program", async () => {
    expect(Object.keys(await import("@harpoc/cli")).sort()).toEqual([
      "createEngine",
      "loadUnlockedEngine",
      "resolveSecretId",
      "resolveVaultDir",
    ]);
  });

  it.each(["cli", "mcp-server"])("%s's build marks its bin executable", (pkg) => {
    const raw = readFileSync(resolve(monorepoRoot, "packages", pkg, "package.json"), "utf-8");
    const scripts = (JSON.parse(raw) as { scripts: Record<string, string> }).scripts;
    expect(scripts.build).toBe(
      `tsc && node -e "require('node:fs').chmodSync('dist/index.js', 0o755)"`,
    );
  });
});

/** A name of this project's as a runner or an installer is handed it: a whole word, a version behind it allowed, no path and no file. */
const OUR_NAME = String.raw`(?:--package=)?["']?(?:@harpoc/[\w-]+|harpoc(?:-mcp)?)(?![\w/-]|\.\w)`;
const FETCHES_OF_OURS = [
  new RegExp(String.raw`\b(?:npx|pnpx|bunx)\s+(?:--registry\s+\S+\s+|-\S+\s+)*${OUR_NAME}`),
  new RegExp(String.raw`\bnpm(?:@\S+)?\s(?:[^\`;&#]*\s)?exec\s(?:[^\`;&#]*\s)?${OUR_NAME}`),
  new RegExp(
    String.raw`\b(?:npm|pnpm|yarn|bun)(?:@\S+)?\s(?:[^\`;&#]*\s)?(?:install|i|add|x|dlx)\s(?:[^\`;&#]*\s)?${OUR_NAME}`,
  ),
  /\bcommand"?\s*[:=]\s*"(?:npx|pnpx|bunx)(?![\w-])/,
];

/**
 * The numbered lines of a text that fetch a name of this project from the npm registry, or start a
 * client's server through a runner that does. The project has published none, so whoever holds the
 * name there is run, and a client's configuration hands it the vault's launch token. A package a
 * pnpm `--filter` names is the checkout's own, and a list of quoted arguments is read as the command
 * line it stands for.
 */
function registryLines(text: string): string[] {
  return text.split("\n").flatMap((line, i) => {
    const command = line
      .replaceAll(/(?:--filter|-F)[=\s]\s*\S+/g, "")
      .replaceAll(/"\s*,\s*"/g, " ");
    return FETCHES_OF_OURS.some((fetch) => fetch.test(command))
      ? [`${String(i + 1)}: ${line.trim()}`]
      : [];
  });
}

// The README alone: it holds this repository's client configurations and the operator's commands,
// and `docs/`, which holds more of both, is another repository that need not stand beside this one.
describe("the README runs harpoc from the checkout", () => {
  let readme: string;
  let entry: string;

  beforeAll(() => {
    readme = readFileSync(resolve(monorepoRoot, "README.md"), "utf-8").replaceAll("\r\n", "\n");
    const { bin } = JSON.parse(
      readFileSync(resolve(monorepoRoot, "packages", "cli", "package.json"), "utf-8"),
    ) as { bin: { harpoc: string } };
    entry = posix.join("packages/cli", bin.harpoc);
  });

  it("no command and no client configuration of README.md fetches a name of this project from the npm registry", () => {
    expect(registryLines(readme)).toEqual([]);
  });

  it("registryLines sees a name of this project's handed to a runner or an installer of npm, pnpm, yarn or bun, and a client's server started through a runner", () => {
    const ours = [
      "npx harpoc init",
      "HARPOC_TOKEN=<YOUR_TOKEN> npx -y harpoc server start --mcp",
      "npx --package=@harpoc/cli vault unlock",
      "npx -p @harpoc/cli harpoc unlock",
      "`npx harpoc-mcp` starts the server",
      "pnpx harpoc init",
      "bunx harpoc init",
      "npm install -g @harpoc/cli",
      "npm i harpoc@1.5.0",
      "npm exec -- harpoc init",
      "npm x harpoc init",
      "npx pnpm dlx harpoc init",
      'pnpm --filter web add -D "@harpoc/sdk"',
      "yarn global add harpoc-mcp",
      "`bun install harpoc`",
      '      "command": "npx",',
      '"command": "pnpx", "args": ["harpoc"]',
      '"command": "bunx", "args": ["harpoc"]',
      'command = "npx"',
      '"command": "cmd", "args": ["/c", "npx", "-y", "harpoc"]',
      "npx --registry https://registry.example harpoc init",
      "npx pnpm@11 dlx harpoc init",
      "npx npm@11 exec harpoc init",
      "Then run npx harpoc.",
      "Install it with npm install -g @harpoc/cli.",
    ];
    expect(registryLines(ours.join("\n"))).toEqual(
      ours.map((line, i) => `${String(i + 1)}: ${line.trim()}`),
    );
  });

  it("registryLines lets npx pnpm, the tools of others and the checkout's own packages pass", () => {
    const others = [
      "npx pnpm install",
      "`npx pnpm --filter @harpoc/cli test`",
      "npx turbo run build",
      "npx -y @modelcontextprotocol/inspector harpoc server start --mcp",
      "allowlisting `node`/`npx` for harpoc is an administrator's decision",
      "npm install -g pnpm",
      "npm install -g pnpm && harpoc init",
      "npm install -g pnpm; harpoc init",
      "`npm install -g pnpm` once, then harpoc starts from the checkout",
      "pnpm install   # links @harpoc/cli",
      "pnpm install --frozen-lockfile --filter @harpoc/core --store-dir /pnpm-store",
      "pnpm exec harpoc --version",
      "npm install harpoc-1.5.0.tgz",
    ];
    expect(registryLines(others.join("\n"))).toEqual([]);
  });

  // The Windows line stands here as it was run on a Windows host: run a changed one there first.
  it("the line that makes harpoc a command, one for POSIX and one for Windows, names the file cli's manifest declares as its bin and stands before the first harpoc command", () => {
    const lines = readme.split("\n");
    const making = lines.filter((line) => /^(?:sudo )?ln -s |^Set-Content /.test(line));
    expect(making).toEqual([
      `sudo ln -s "$PWD/${entry}" /usr/local/bin/harpoc`,
      `Set-Content -Encoding Oem "$env:LOCALAPPDATA\\Microsoft\\WindowsApps\\harpoc.cmd" ('@"{0}" "{1}" %*' -f (Get-Command node).Source, "$PWD\\${entry.replaceAll("/", "\\")}")`,
    ]);
    expect(lines.indexOf(making.at(-1) as string)).toBeLessThan(
      lines.findIndex((line) => line.startsWith("harpoc ")),
    );
  });

  it("each client configuration that opens a vault starts node on that file by its absolute path, and the bridge's starts harpoc-mcp", () => {
    const servers = [...readme.matchAll(/^```json\n(\{\n {2}"mcpServers":[\s\S]*?)^```$/gm)].map(
      (block) =>
        (
          JSON.parse(block[1] as string) as {
            mcpServers: { harpoc: { command: string; args: string[] } };
          }
        ).mcpServers.harpoc,
    );
    const direct = ["node", `<checkout>/${entry}`, "server", "start", "--mcp"];
    const bridge = ["harpoc-mcp", "--url"];
    expect(
      servers.map(({ command, args }) => [command, ...args.slice(0, command === "node" ? 4 : 1)]),
    ).toEqual([direct, direct, direct, bridge, bridge]);
  });
});

const DEPENDENCY_BLOCKS = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "peerDependenciesMeta",
  "optionalDependencies",
] as const;

describe("manifest dependency blocks are sorted", () => {
  const manifests = MANIFESTS;

  it("finds the root manifest and every package's", () => {
    expect(manifests.length).toBeGreaterThanOrEqual(14);
  });

  it.each(manifests)("%s lists every dependency block in code-unit order", (path) => {
    const manifest = JSON.parse(readFileSync(resolve(monorepoRoot, path), "utf-8")) as Record<
      string,
      Record<string, unknown> | undefined
    >;
    for (const block of DEPENDENCY_BLOCKS) {
      const names = Object.keys(manifest[block] ?? {});
      expect(names, `${path} ${block}`).toEqual([...names].sort());
    }
  });
});

// RED before turbo.json named them: turbo 2 runs tasks in strict env mode, so
// the variables ci.yml sets for the test step — the required-tier gate and the
// provisioned macOS keychain, two at the RED, the series file the Windows legs
// upload joining them later — never reached a vitest worker under `pnpm test`;
// the gate was inert and the keychain suites ran against the runner's login
// keychain. The two-UID suite's users, the opt-in of the README block's row
// (systemd-credential.test.ts) and the prefix of the pinned OpenSSH ride the same list.
describe("turbo env pass-through", () => {
  it("the test task names the seven variables ci.yml sets for it", () => {
    const raw = readFileSync(resolve(monorepoRoot, "turbo.json"), "utf-8");
    const turbo = JSON.parse(raw) as {
      tasks: Record<string, { env?: string[] }>;
    };
    expect(turbo.tasks["test"]?.env).toEqual([
      "HARPOC_REQUIRE_PLATFORM_TESTS",
      "HARPOC_TEST_KEYCHAIN",
      "HARPOC_SERIES_FILE",
      "HARPOC_TWO_UID_VAULT_USER",
      "HARPOC_TWO_UID_AGENT_USER",
      "HARPOC_RUN_README_UNLOCK_KEY_BLOCK",
      "HARPOC_OPENSSH_PQ_DIR",
    ]);
  });

  it("the test task's env list is exactly what ci.yml exports to its test steps", () => {
    const turbo = JSON.parse(readFileSync(resolve(monorepoRoot, "turbo.json"), "utf-8")) as {
      tasks: Record<string, { env?: string[] }>;
    };
    const ci = readFileSync(resolve(monorepoRoot, ".github", "workflows", "ci.yml"), "utf-8");
    const exported = ciTestEnvNames(ci);
    expect(exported.length).toBeGreaterThanOrEqual(3);
    expect([...(turbo.tasks["test"]?.env ?? [])].sort()).toEqual(exported);
  });
});

describe("ci.yml's triggers", () => {
  it("ci.yml starts on a push to main, a pull request to main and a manual start, and on nothing else", () => {
    const ci = readFileSync(resolve(monorepoRoot, ".github", "workflows", "ci.yml"), "utf-8");
    expect(yamlBlock(ci, "on")).toEqual([
      "  push:",
      "    branches: [main]",
      "  pull_request:",
      "    branches: [main]",
      "  workflow_dispatch:",
    ]);
  });
});

describe("ci.yml's time limits", () => {
  it("every job of ci.yml has a timeout-minutes of its own", () => {
    const jobs = yamlBlock(workflowText("ci.yml"), "jobs").flatMap(
      (line) => /^ {2}(\S[^:]*)/.exec(line)?.[1] ?? [],
    );
    expect(jobs.length).toBeGreaterThan(0);
    expect(
      jobs.filter(
        (job) => !ciJobLines(job).some((line) => /^ {4}timeout-minutes: [1-9]\d*$/.test(line)),
      ),
    ).toEqual([]);
  });
});

describe("ci.yml's static job", () => {
  it("runs typecheck, lint and the format check behind a build, on Node 24 and 26", () => {
    const lines = ciJobLines("static");
    expect(lines).toContain("    runs-on: ubuntu-latest");
    expect(inlineList(lines, "node-version")).toEqual(["24", "26"]);
    expect(jobStepLines(lines)).toEqual([
      "      - uses: actions/checkout",
      "      - uses: pnpm/action-setup",
      "      - uses: actions/setup-node",
      "        with:",
      "          node-version: ${{ matrix.node-version }}",
      "          check-latest: true",
      "          cache: pnpm",
      "      - run: pnpm install",
      "      - run: pnpm build",
      "      - run: pnpm typecheck",
      "      - run: pnpm lint",
      "      - run: pnpm format:check",
    ]);
  });

  it("build-and-test builds, and ends on the format check", () => {
    const lines = ciJobLines("build-and-test");
    expect(lines.filter((line) => line.startsWith("      - run: "))).toEqual([
      "      - run: pnpm install",
      "      - run: pnpm build",
      "      - run: pnpm format:check",
    ]);
    expect(lines.filter((line) => /pnpm (?:typecheck|lint)\b/.test(line))).toEqual([]);
    expect(lines.at(-1)).toBe("      - run: pnpm format:check");
  });

  it("build-and-test's three test steps have these lines and no other, comments aside, and below-floor's last step gains no line", () => {
    const steps = (job: string): string[] =>
      jobStepLines(ciJobLines(job))
        .join("\n")
        .trimEnd()
        .split(/\n(?= {6}- )/);
    const tests = steps("build-and-test")
      .map((step) => step.split("\n").filter((line) => !/^\s*#/.test(line)))
      .filter((step) => step.some((line) => /\bpnpm test\b/.test(line)));
    expect(tests).toEqual([
      [
        "      - name: Test (Windows, native OpenSSH client required for the ssh-live tier)",
        "        if: runner.os == 'Windows'",
        "        env:",
        "          HARPOC_REQUIRE_PLATFORM_TESTS: ssh-live,job-wrapper",
        "          HARPOC_SERIES_FILE: ${{ runner.temp }}/harpoc-series.md",
        "        run: pnpm test",
      ],
      [
        "      - name: Test (macOS, keychain + sandbox-exec tiers required)",
        "        if: runner.os == 'macOS'",
        "        env:",
        "          HARPOC_REQUIRE_PLATFORM_TESTS: keychain,isolation,fs-isolation,ssh-live,system-localhost",
        "        run: pnpm test --concurrency=1",
      ],
      [
        "      - name: Test (Linux, D-Bus session with unlocked keyring - required Secret Service/keyring/isolation/fs-isolation)",
        "        if: runner.os == 'Linux'",
        "        env:",
        "          HARPOC_REQUIRE_PLATFORM_TESTS: secret-service,keyring,isolation,fs-isolation,ssh-live,two-uid,systemd-creds,system-localhost${{ matrix.openssh == 'pq' && ',openssh-pq' || '' }}",
        '          HARPOC_RUN_README_UNLOCK_KEY_BLOCK: "1"',
        "        run: dbus-run-session -- sh -c 'echo harpoc-ci | gnome-keyring-daemon --unlock; keyctl link @u @s || true; pnpm test'",
      ],
    ]);
    const last = steps("below-floor").at(-1)?.split("\n") ?? [];
    expect(last.filter((line) => !line.startsWith("          "))).toEqual([
      "      - name: Compare the exit code and both streams of the two binaries with the refusal",
      "        run: |",
    ]);
    expect(last).toHaveLength(34);
  });
});

const RELEASE_NOTES_DIR = /\.github\W+releases/;

describe("ci.yml's notes-only path", () => {
  it.each(["build-and-test", "below-floor"])(
    "%s needs the deciding job and runs unless it answered skip",
    (job) => {
      const lines = ciJobLines(job);
      expect(lines).toContain("    needs: scope");
      expect(lines.filter((line) => /^ {4}if:/.test(line))).toEqual([
        "    if: needs.scope.outputs.suites != 'skip'",
      ]);
    },
  );

  it("ci.yml has these top-level and job-level lines and no other, and no line names continue-on-error", () => {
    const ci = workflowText("ci.yml");
    const lines = ci.split(/\r?\n/);
    expect(lines.filter((line) => line.includes("continue-on-error"))).toEqual([]);
    expect(lines.filter((line) => /^[^\s#]/.test(line))).toEqual([
      "name: CI",
      "on:",
      "permissions:",
      "jobs:",
    ]);
    expect(yamlBlock(ci, "jobs").filter((line) => /^ {2,4}\S/.test(line))).toEqual([
      "  scope:",
      "    name: scope (a push of release notes alone runs no suite)",
      "    runs-on: ubuntu-latest",
      "    timeout-minutes: 10",
      "    permissions:",
      "    outputs:",
      "    steps:",
      "  static:",
      "    name: static (${{ matrix.node-version }})",
      "    runs-on: ubuntu-latest",
      "    timeout-minutes: 60",
      "    strategy:",
      "    steps:",
      "  build-and-test:",
      "    needs: scope",
      "    if: needs.scope.outputs.suites != 'skip'",
      "    name: build-and-test (${{ matrix.os }}, ${{ matrix.node-version }})",
      "    runs-on: ${{ matrix.os }}",
      "    timeout-minutes: 60",
      "    strategy:",
      "    steps:",
      "  below-floor:",
      "    needs: scope",
      "    if: needs.scope.outputs.suites != 'skip'",
      "    runs-on: ubuntu-latest",
      "    timeout-minutes: 60",
      "    strategy:",
      "    steps:",
    ]);
  });

  it("the deciding job hands on the script's one output, and it alone may read runs", () => {
    const lines = ciJobLines("scope");
    expect(
      lines.slice(lines.indexOf("    permissions:") + 1, lines.indexOf("    outputs:")),
    ).toEqual(["      contents: read", "      actions: read"]);
    expect(lines).toContain("      suites: ${{ steps.decide.outputs.suites }}");
    expect(jobStepLines(lines)).toEqual([
      "      - uses: actions/checkout",
      "      - uses: actions/setup-node",
      "        with:",
      "          node-version: 24",
      "      - name: Decide whether this push runs the suites",
      "        id: decide",
      "        env:",
      "          GITHUB_TOKEN: ${{ github.token }}",
      "        run: node .github/scripts/notes-only.mjs",
    ]);
    expect(yamlBlock(workflowText("ci.yml"), "permissions")).toEqual(["  contents: read"]);
  });

  it("no source, script, workflow or deploy file names the release notes' folder, whole or in adjacent pieces, but release.yml, the deciding script and its rows", () => {
    const naming = [
      ...WORKSPACE.flatMap((pkg) => [`packages/${pkg}/src`, `packages/${pkg}/scripts`]),
      ".github/scripts",
      ".github/workflows",
      "deploy",
    ]
      .flatMap(filesUnder)
      .filter((path) => RELEASE_NOTES_DIR.test(readFileSync(resolve(monorepoRoot, path), "utf8")));
    expect(naming.sort()).toEqual([
      ".github/scripts/notes-only.mjs",
      ".github/workflows/release.yml",
      "packages/integration/src/helpers/notes-only.ts",
      "packages/integration/src/notes-only.answer.test.ts",
      "packages/integration/src/notes-only.diff.test.ts",
    ]);
  });
});

describe("turbo's global hash names the root files every package's tasks read", () => {
  it("globalDependencies names tsconfig.base.json and eslint.config.js", () => {
    const turbo = JSON.parse(readFileSync(resolve(monorepoRoot, "turbo.json"), "utf-8")) as {
      globalDependencies?: string[];
    };
    expect(turbo.globalDependencies).toEqual(["tsconfig.base.json", "eslint.config.js"]);
  });
});

describe("the base lib is ES2022 without DOM", () => {
  it("tsconfig.base.json's lib is ES2022 alone and only web-ui's tsconfig.json names a DOM lib", () => {
    const base = JSON.parse(readFileSync(resolve(monorepoRoot, "tsconfig.base.json"), "utf-8")) as {
      compilerOptions: { lib?: string[] };
    };
    expect(base.compilerOptions.lib).toEqual(["ES2022"]);
    const namingDom = WORKSPACE.flatMap((pkg) =>
      readdirSync(resolve(monorepoRoot, "packages", pkg))
        .filter((file) => /^tsconfig.*\.json$/.test(file))
        .map((file) => `packages/${pkg}/${file}`),
    ).filter((path) => {
      const config = JSON.parse(readFileSync(resolve(monorepoRoot, path), "utf-8")) as {
        compilerOptions?: { lib?: string[] };
      };
      return (config.compilerOptions?.lib ?? []).some((lib) => /^dom(\.|$)/i.test(lib));
    });
    expect(namingDom).toEqual(["packages/web-ui/tsconfig.json"]);
  });

  it("shared's product code names no Node-only global and imports no node: module (it builds with Node's types, and web-ui runs it in the browser)", () => {
    const files = readdirSync(sharedSrcDir, { recursive: true, encoding: "utf8" })
      .map((path) => path.split(sep).join("/"))
      .filter(
        (path) =>
          path.endsWith(".ts") &&
          !path.endsWith(".test.ts") &&
          !path.split("/").includes("__fixtures__"),
      )
      .sort();
    expect(files.length).toBeGreaterThan(0);
    const uses = files.flatMap((file) => {
      const { code, uncommented } = stripSource(readFileSync(resolve(sharedSrcDir, file), "utf8"));
      const found = [
        ...[...uncommented.matchAll(/(?<![\w$.])(?:from|import\s*\(?)\s*["'`](node:[^"'`]*)/g)].map(
          (match) => match[1] ?? "",
        ),
        ...(/(?<![\w$])require\s*\(/.test(code) ? ["require("] : []),
        ...NODE_ONLY_GLOBALS.filter((identifier) =>
          new RegExp(`(?<![\\w$])${identifier}(?![\\w$])`).test(code),
        ),
      ];
      return found.map((identifier) => `${file}: ${identifier}`);
    });
    expect(uses).toEqual([]);
  });

  it("eslint.config.js refuses the same names in shared's product code, require, node: imports, Node's builtin modules by their bare names, globalThis.process and globalThis.Buffer included", async () => {
    type FlatConfig = { files?: unknown; ignores?: unknown; rules?: Record<string, unknown> };
    const { default: configs } = (await import(
      pathToFileURL(resolve(monorepoRoot, "eslint.config.js")).href
    )) as { default: FlatConfig[] };
    const blocks = configs.filter(
      (config) => JSON.stringify(config.files) === JSON.stringify(["packages/shared/src/**/*.ts"]),
    );
    expect(blocks).toHaveLength(1);
    const block = blocks[0] as FlatConfig;
    expect(block.ignores).toEqual([
      "packages/shared/src/**/*.test.ts",
      "packages/shared/src/**/__fixtures__/**",
    ]);
    expect(block.rules).toEqual({
      "no-restricted-globals": ["error", ...NODE_ONLY_GLOBALS, "require"],
      "no-restricted-imports": [
        "error",
        {
          paths: builtinModules.filter((name) => !name.startsWith("node:")),
          patterns: ["node:*"],
        },
      ],
      "no-restricted-properties": [
        "error",
        { object: "globalThis", property: "process" },
        { object: "globalThis", property: "Buffer" },
      ],
    });
  });

  it("shared's written errno list is node's own", () => {
    const nodeCodes = new Set([
      ...[...getSystemErrorMap().values()].map(([name]) => name),
      ...Object.values(dns as Record<string, unknown>).filter(
        (value): value is string => typeof value === "string",
      ),
      "UNKNOWN",
    ]);
    expect(new Set(ERRNO_CODES)).toEqual(nodeCodes);
  });

  it("eslint.config.js refuses, in test files, the .ts files under __fixtures__ and test-utils' source, .not.toContain(<name>) for every constant name the redaction sweep checks for absence, .not.toHaveBeenCalled and .not.toBeCalled, and a process listener of unhandledRejection or uncaughtException", async () => {
    type FlatConfig = { files?: unknown; ignores?: unknown; rules?: Record<string, unknown> };
    const { default: configs } = (await import(
      pathToFileURL(resolve(monorepoRoot, "eslint.config.js")).href
    )) as { default: FlatConfig[] };
    const files = [
      "packages/*/src/**/*.test.ts",
      "packages/*/src/**/*.test.tsx",
      "packages/*/src/**/__fixtures__/**/*.ts",
      "packages/test-utils/src/**/*.ts",
    ];
    const blocks = configs.filter(
      (config) => JSON.stringify(config.files) === JSON.stringify(files),
    );
    expect(blocks).toHaveLength(1);
    expect(blocks[0]).toEqual({
      files,
      rules: {
        "no-restricted-syntax": [
          "error",
          {
            selector: `CallExpression[callee.property.name="toContain"][callee.object.type="MemberExpression"][callee.object.property.name="not"][arguments.0.type="Identifier"][arguments.0.name=/^(?:${CREDENTIAL_NEEDLE_NAMES.join("|")})$/]`,
            message: EXPECT_ABSENT_MESSAGE,
          },
          {
            selector: `MemberExpression[property.name=/^(?:toHaveBeenCalled|toBeCalled)$/][object.type="MemberExpression"][object.property.name="not"]`,
            message: CALLED_TIMES_MESSAGE,
          },
          {
            selector: `CallExpression[callee.object.name="process"][callee.property.name=/^(?:on|once|addListener|prependListener|prependOnceListener)$/][arguments.0.value=/^(?:unhandledRejection|uncaughtException)$/]`,
            message: WATCH_UNHANDLED_MESSAGE,
          },
        ],
      },
    });
  });

  it("the root config reports .not.toContain on a listed name in a test file and passes a literal needle and expectAbsent", async () => {
    const { ESLint } = await import("eslint");
    const linter = new ESLint({
      cwd: monorepoRoot,
      overrideConfigFile: resolve(monorepoRoot, "eslint.config.js"),
    });
    const filePath = resolve(monorepoRoot, "packages", "core", "src", "example.test.ts");
    const lint = async (code: string) =>
      (await linter.lintText(code, { filePath }))
        .flatMap((result) => result.messages)
        .map(({ ruleId, severity, message }) => ({ ruleId, severity, message }));
    expect(await lint("expect(text).not.toContain(SECRET);\n")).toEqual([
      { ruleId: "no-restricted-syntax", severity: 2, message: EXPECT_ABSENT_MESSAGE },
    ]);
    expect(await lint('expect(text).not.toContain("x");\n')).toEqual([]);
    expect(await lint("expectAbsent(text, SECRET);\n")).toEqual([]);
  });

  it("the root config reports .not.toHaveBeenCalled and .not.toBeCalled in a test file, a split chain and expect.soft included, and in a fixture and test-utils' source, and passes toHaveBeenCalledTimes(0) and .not.toHaveBeenCalledWith", async () => {
    const { ESLint } = await import("eslint");
    const linter = new ESLint({
      cwd: monorepoRoot,
      overrideConfigFile: resolve(monorepoRoot, "eslint.config.js"),
    });
    const lint = async (code: string, ...path: string[]) =>
      (await linter.lintText(code, { filePath: resolve(monorepoRoot, "packages", ...path) }))
        .flatMap((result) => result.messages)
        .map(({ ruleId, severity, message }) => ({ ruleId, severity, message }));
    const testFile = ["core", "src", "example.test.ts"];
    const refused = [
      { ruleId: "no-restricted-syntax", severity: 2, message: CALLED_TIMES_MESSAGE },
    ];
    expect(await lint("expect(spy).not.toHaveBeenCalled();\n", ...testFile)).toEqual(refused);
    expect(await lint("expect(spy).not.toBeCalled();\n", ...testFile)).toEqual(refused);
    expect(await lint("expect(spy)\n  .not\n  .toHaveBeenCalled();\n", ...testFile)).toEqual(
      refused,
    );
    expect(await lint("expect.soft(spy).not.toHaveBeenCalled();\n", ...testFile)).toEqual(refused);
    expect(
      await lint("expect(spy).not.toHaveBeenCalled();\n", "core", "src", "__fixtures__", "x.ts"),
    ).toEqual(refused);
    expect(
      await lint("expect(spy).not.toHaveBeenCalled();\n", "test-utils", "src", "x.ts"),
    ).toEqual(refused);
    expect(await lint("expect(spy).toHaveBeenCalledTimes(0);\n", ...testFile)).toEqual([]);
    expect(await lint("expect(spy).not.toHaveBeenCalledWith(x);\n", ...testFile)).toEqual([]);
  });

  it("the root config reports process.on, once, addListener, prependListener and prependOnceListener of unhandledRejection and uncaughtException in a test file, in a fixture and in test-utils' source, and passes them in product code, another event, process.off and watchUnhandled", async () => {
    const { ESLint } = await import("eslint");
    const linter = new ESLint({
      cwd: monorepoRoot,
      overrideConfigFile: resolve(monorepoRoot, "eslint.config.js"),
    });
    const lint = async (code: string, ...path: string[]) =>
      (await linter.lintText(code, { filePath: resolve(monorepoRoot, "packages", ...path) }))
        .flatMap((result) => result.messages)
        .map(({ ruleId, severity, message }) => ({ ruleId, severity, message }));
    const testFile = ["core", "src", "example.test.ts"];
    const refused = [
      { ruleId: "no-restricted-syntax", severity: 2, message: WATCH_UNHANDLED_MESSAGE },
    ];
    for (const method of ["on", "once", "addListener", "prependListener", "prependOnceListener"]) {
      for (const event of ["unhandledRejection", "uncaughtException"]) {
        const code = `process.${method}("${event}", heard);\n`;
        expect(await lint(code, ...testFile)).toEqual(refused);
        expect(await lint(code, "core", "src", "__fixtures__", "x.ts")).toEqual(refused);
        expect(await lint(code, "test-utils", "src", "x.ts")).toEqual(refused);
        expect(await lint(code, "core", "src", "example.ts")).toEqual([]);
      }
    }
    expect(await lint('process.on("SIGTERM", heard);\n', ...testFile)).toEqual([]);
    expect(await lint('process.off("unhandledRejection", heard);\n', ...testFile)).toEqual([]);
    expect(await lint("const watched = watchUnhandled();\nwatched.stop();\n", ...testFile)).toEqual(
      [],
    );
  });

  it("the root config reports execFileSync, execSync and spawnSync whose call does not itself name a timeout, in a test file, in a fixture and in the source of test-utils, integration's helpers and e2e, and passes a call that does, a mock of the name, an asynchronous spawn and product code", async () => {
    const { ESLint } = await import("eslint");
    const linter = new ESLint({
      cwd: monorepoRoot,
      overrideConfigFile: resolve(monorepoRoot, "eslint.config.js"),
    });
    const lint = async (code: string, ...path: string[]) =>
      (await linter.lintText(`${code}\n`, { filePath: resolve(monorepoRoot, "packages", ...path) }))
        .flatMap((result) => result.messages)
        .map(({ ruleId, severity, message }) => ({ ruleId, severity, message }));
    const testFile = ["core", "src", "example.test.ts"];
    const refused = [
      { ruleId: "suites/sync-spawn-timeout", severity: 2, message: SYNC_SPAWN_TIMEOUT_MESSAGE },
    ];
    for (const code of [
      'spawnSync("a");',
      'execFileSync("a", [], { env });',
      'execSync("a", { env });',
      'cp.spawnSync("a", []);',
      'spawnSync("a", [], opts);',
      'spawnSync("a", [], { ...opts });',
      'spawnSync("a", [], { env: { timeout: 1 } });',
    ]) {
      expect(await lint(code, ...testFile), code).toEqual(refused);
    }
    for (const path of [
      ["web-ui", "src", "example.test.tsx"],
      ["core", "src", "__fixtures__", "x.ts"],
      ["test-utils", "src", "x.ts"],
      ["integration", "src", "helpers", "x.ts"],
      ["e2e", "src", "harness", "x.ts"],
    ]) {
      expect(await lint('spawnSync("a");', ...path), path.join("/")).toEqual(refused);
    }
    for (const code of [
      'spawnSync("a", [], { timeout: 1 });',
      'execFileSync("a", [], { timeout: 1 });',
      'execSync("a", { timeout: 1 });',
      'cp.spawnSync("a", [], { ...opts, timeout });',
      "vi.mocked(spawnSync).mockReturnValue({});",
      "expect(spawnSync).toHaveBeenCalledTimes(0);",
      "run({ spawnSync: () => ({ status: 0 }) });",
      'spawn("a", []);',
    ]) {
      expect(await lint(code, ...testFile), code).toEqual([]);
    }
    expect(await lint('spawnSync("a");', "core", "src", "example.ts")).toEqual([]);
  });
});

// vite 8 transforms a file under the tsconfig.json that includes it; these packages
// keep their tests out of it, so without the key a test would lose
// verbatimModuleSyntax and an import it uses only as a type would be dropped.
const TYPECHECKED = WORKSPACE.filter((pkg) =>
  existsSync(resolve(monorepoRoot, "packages", pkg, "tsconfig.typecheck.json")),
);

describe("vitest and vite transform each package's tests under its tsconfig.typecheck.json", () => {
  it("finds the ten packages with a tsconfig.typecheck.json", () => {
    expect(TYPECHECKED).toEqual([
      "cert-manager",
      "cli",
      "core",
      "egress-proxy",
      "mcp-server",
      "oauth-proxy",
      "rest-api",
      "sdk",
      "shared",
      "web-ui",
    ]);
  });

  it.each(TYPECHECKED)("%s's configuration sets tsconfig to tsconfig.typecheck.json", (pkg) => {
    const dir = resolve(monorepoRoot, "packages", pkg);
    const file = existsSync(resolve(dir, "vitest.config.ts"))
      ? "vitest.config.ts"
      : "vite.config.ts";
    const config = readFileSync(resolve(dir, file), "utf-8");
    expect(config).toMatch(/^export default defineConfig\(\{$/m);
    expect(config).toMatch(/^ {2}tsconfig: "tsconfig\.typecheck\.json",$/m);
  });
});

const LANES = [
  { pkg: "core", list: "ARGON2_FILES", setup: "src/__fixtures__/wide-lane.ts" },
  { pkg: "cli", list: "ARGON2_FILES", setup: "src/__fixtures__/wide-lane.ts" },
  { pkg: "integration", list: "WIDE_FILES", setup: "src/helpers/wide-lane.ts" },
] as const;

const BUILT_ARGON2 = String.raw`[^"\`]*/core/dist/crypto/argon2\.js`;

/** `seam` is the specifier of the module the guard's set-up mocks, as a regular expression; the files in `replacesWhole` mock it themselves, with a stand-in that never derives. */
const SEAMS: Record<(typeof LANES)[number]["pkg"], { seam: string; replacesWhole: string[] }> = {
  core: { seam: "argon2", replacesWhole: ["src/storage/at-rest-opacity.test.ts"] },
  cli: { seam: BUILT_ARGON2, replacesWhole: [] },
  integration: { seam: BUILT_ARGON2, replacesWhole: [] },
};

const ARGON2_LANE_WIDTH = `const argon2LaneWorkers =
  totalmem() >= 30 * GIB
    ? ARGON2_LANE_WORKERS.large
    : totalmem() >= 15 * GIB
      ? ARGON2_LANE_WORKERS.standard
      : ARGON2_LANE_WORKERS.small;
`;

/** The entries of `const <name> = [ … ];` in a package's vitest config, read as text; any other line is kept, so that the row on the listed paths reds on it instead of missing it. */
function laneList(pkg: string, name: string): string[] {
  const body = new RegExp(`^const ${name} = \\[\\n([\\s\\S]*?)\\n\\];$`, "m").exec(
    packageText(pkg, "vitest.config.ts"),
  );
  const lines = body?.[1]?.split("\n") ?? [];
  return lines.map((line) => /^ {2}"([^"]+)",$/.exec(line)?.[1] ?? line);
}

function filesUnder(dir: string): string[] {
  const at = resolve(monorepoRoot, dir);
  if (!existsSync(at)) return [];
  return readdirSync(at, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(monorepoRoot, resolve(entry.parentPath, entry.name)))
    .map((path) => path.split(sep).join("/"));
}

function sourceFiles(pkg: string): string[] {
  return filesUnder(`packages/${pkg}/src`)
    .map((path) => path.slice(`packages/${pkg}/`.length))
    .filter((file) => /\.tsx?$/.test(file));
}

function testFiles(pkg: string): string[] {
  return globSync(configDefaults.include, {
    cwd: resolve(monorepoRoot, "packages", pkg),
    exclude: configDefaults.exclude,
  }).map((file) => file.split(sep).join("/"));
}

/** A package's list names the smaller of its two lanes, which is the wide one in integration alone. */
function wideFiles(pkg: string, list: "ARGON2_FILES" | "WIDE_FILES"): string[] {
  const listed = laneList(pkg, list);
  return testFiles(pkg).filter((file) => listed.includes(file) === (list === "WIDE_FILES"));
}

/** The three widths of `const ARGON2_LANE_WORKERS = { large: n, standard: n, small: n };`, read as text. */
function laneWorkers(pkg: string): { large: number; standard: number; small: number } {
  const found =
    /^const ARGON2_LANE_WORKERS = \{ large: (\d), standard: (\d), small: (\d) \};$/m.exec(
      packageText(pkg, "vitest.config.ts"),
    );
  return { large: Number(found?.[1]), standard: Number(found?.[2]), small: Number(found?.[3]) };
}

function widthRefusal(pkg: string): string {
  return `VITEST_MAX_WORKERS replaces the width of every lane, the capped Argon2id one included: unset it, and set the lane's own maxWorkers in packages/${pkg}/vitest.config.ts instead.`;
}

describe("the lanes of the capped packages", () => {
  it.each(LANES)("$pkg's $list names test files that exist, each once", ({ pkg, list }) => {
    const files = laneList(pkg, list);
    expect(files.length).toBeGreaterThan(0);
    expect(new Set(files).size).toBe(files.length);
    expect(
      files.filter(
        (file) =>
          !/^src\/.+\.test\.tsx?$/.test(file) ||
          !existsSync(resolve(monorepoRoot, "packages", pkg, file)),
      ),
    ).toEqual([]);
  });

  it.each(LANES)(
    "$pkg builds both lanes from $list alone, the wide one first and with the guard's set-up",
    ({ pkg, list, setup }) => {
      const config = packageText(pkg, "vitest.config.ts");
      const once = (line: string): void => {
        expect(config.split("\n").filter((l) => l.trim() === line)).toHaveLength(1);
      };
      expect(config.split("\n").filter((l) => l.trim() === "extends: true,")).toHaveLength(2);
      once(`include: ${list},`);
      once(`exclude: [...configDefaults.exclude, ...${list}],`);
      once(`setupFiles: ["${setup}"],`);
      once("maxWorkers: argon2LaneWorkers,");
      once("sequence: { groupOrder: 0 },");
      once("sequence: { groupOrder: 1 },");
      once("const GIB = 2 ** 30;");
      const at = (text: string): number => config.indexOf(text);
      expect(at(`name: "${pkg}-wide"`)).toBeGreaterThan(-1);
      expect(at(`setupFiles: ["${setup}"]`)).toBeGreaterThan(at(`name: "${pkg}-wide"`));
      expect(at(`name: "${pkg}-argon2"`)).toBeGreaterThan(at(`setupFiles: ["${setup}"]`));
      expect(at("maxWorkers: argon2LaneWorkers,")).toBeGreaterThan(at(`name: "${pkg}-argon2"`));
      expect(at("sequence: { groupOrder: 0 },")).toBeGreaterThan(at(`name: "${pkg}-wide"`));
      expect(at(`name: "${pkg}-argon2"`)).toBeGreaterThan(at("sequence: { groupOrder: 0 },"));
      expect(at("sequence: { groupOrder: 1 },")).toBeGreaterThan(at(`name: "${pkg}-argon2"`));
      expect(config).toContain(ARGON2_LANE_WIDTH);
      const guard = stripSource(packageText(pkg, setup)).uncommented;
      expect([...guard.matchAll(/\brefuseDerivation\(([^)]*)\)/g)].map((call) => call[1])).toEqual([
        "refused",
      ]);
      expect(guard).toContain(
        "\nafterAll(() => {\n  if (refused.count > 0) throw new Error(wideLaneViolation(REMEDY, refused.count));\n});\n",
      );
    },
  );

  it.each(LANES)(
    "no wide test file of $pkg gets round the guard's mock with a mock of its own, an unmock or an importActual, save one whose stand-in never derives: the guard does not see a derivation behind them",
    ({ pkg, list, setup }) => {
      const { seam, replacesWhole } = SEAMS[pkg];
      const callOnSeam = (names: string): RegExp =>
        new RegExp(String.raw`\b(?:${names})(?:<[\s\S]*?>)?\(\s*(?:import\(\s*)?["\`]${seam}["\`]`);
      expect(callOnSeam("mock").test(stripSource(packageText(pkg, setup)).uncommented)).toBe(true);
      const getsRound = callOnSeam("mock|doMock|unmock|doUnmock|importActual");
      const found = testFiles(pkg).filter((file) => getsRound.test(packageText(pkg, file)));
      expect(replacesWhole.filter((file) => !found.includes(file))).toEqual([]);
      const wide = wideFiles(pkg, list);
      expect(wide).toContain(setup.replace(/\.ts$/, ".test.ts"));
      expect(found.filter((file) => wide.includes(file) && !replacesWhole.includes(file))).toEqual(
        [],
      );
    },
  );

  it("the Argon2 lanes hold six workers in all on a machine of each size, and one each on the smallest", () => {
    const workers = LANES.map(({ pkg }) => laneWorkers(pkg));
    expect(workers.map((w) => w.large)).toEqual([1, 2, 3]);
    expect(workers.map((w) => w.standard)).toEqual([2, 2, 2]);
    expect(workers.map((w) => w.small)).toEqual([1, 1, 1]);
  });

  it("core's wide lane is capped at 12 as the lesser of that and vitest's default, so a machine with fewer processors keeps its default width, and the cap is not in the Argon2 lane", () => {
    const cap = "maxWorkers: Math.min(12, Math.max(availableParallelism() - 1, 1)),";
    const config = stripSource(packageText("core", "vitest.config.ts")).uncommented;
    const widths = (text: string): string[] =>
      text
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.includes("maxWorkers") && line !== `"${widthRefusal("core")}",`);
    const wide = config.slice(
      config.indexOf('name: "core-wide"'),
      config.indexOf('name: "core-argon2"'),
    );
    expect(widths(wide)).toEqual([cap]);
    expect(widths(config)).toEqual([cap, "maxWorkers: argon2LaneWorkers,"]);
  });

  it.each(LANES)(
    "$pkg's config refuses to load where VITEST_MAX_WORKERS is set and names the line to change instead",
    async ({ pkg }) => {
      const path = resolve(monorepoRoot, "packages", pkg, "vitest.config.ts");
      vi.stubEnv("VITEST_MAX_WORKERS", "4");
      try {
        await expect(import(pathToFileURL(path).href)).rejects.toThrow(widthRefusal(pkg));
      } finally {
        vi.unstubAllEnvs();
      }
    },
  );

  it("cli lists every source file that names the built binary", () => {
    const namesBinary = /"dist",\s*"index\.js"|(?<!(?<![\w-])(?!cli\/)[\w-]+\/)dist\/index\.js/;
    expect(
      [
        'resolve(pkgRoot, "dist", "index.js")',
        'resolve(pkgRoot, "dist/index.js")',
        'new URL("../dist/index.js", import.meta.url)',
        "packages/cli/dist/index.js",
        "packages/mcp-server/dist/index.js",
        "../../core/dist/index.js",
      ].map((line) => namesBinary.test(line)),
    ).toEqual([true, true, true, true, false, false]);
    const naming = sourceFiles("cli").filter((path) => namesBinary.test(packageText("cli", path)));
    expect(naming).toContain("src/cli-binary.e2e.test.ts");
    expect(naming.filter((path) => !laneList("cli", "ARGON2_FILES").includes(path))).toEqual([]);
  });
});

const OUT_OF_PACKAGE_INPUTS = [
  "$TURBO_ROOT$/.github/workflows/*.yml",
  "$TURBO_ROOT$/.github/scripts/**",
  "$TURBO_ROOT$/deploy/**",
  "$TURBO_ROOT$/README.md",
  "$TURBO_ROOT$/package.json",
  "$TURBO_ROOT$/pnpm-workspace.yaml",
  "$TURBO_ROOT$/pnpm-lock.yaml",
  "$TURBO_ROOT$/.prettierignore",
  "$TURBO_ROOT$/.gitignore",
  "$TURBO_ROOT$/vitest.config.ts",
  "$TURBO_ROOT$/packages/*/package.json",
  "$TURBO_ROOT$/packages/*/src/**/*.ts",
  "$TURBO_ROOT$/packages/*/src/**/*.tsx",
  "$TURBO_ROOT$/packages/*/src/**",
  "$TURBO_ROOT$/packages/*/scripts/**",
  "$TURBO_ROOT$/packages/*/vitest.config.ts",
  "$TURBO_ROOT$/packages/*/vite.config.ts",
  "$TURBO_ROOT$/packages/*/tsconfig.typecheck.json",
  "!$TURBO_ROOT$/**/NUL",
];

describe("integration's test task names the files it reads outside its package", () => {
  type PackageTurbo = {
    extends?: string[];
    tasks: Record<string, { inputs?: string[]; env?: string[]; dependsOn?: string[] }>;
  };
  let config: PackageTurbo;

  beforeAll(() => {
    config = JSON.parse(readFileSync(resolve(pkgRoot, "turbo.json"), "utf-8")) as PackageTurbo;
  });

  it("extends the root configuration and keeps its package's own files in the hash", () => {
    expect(config.extends).toEqual(["//"]);
    expect(config.tasks["test"]?.inputs).toContain("$TURBO_DEFAULT$");
  });

  it.each(OUT_OF_PACKAGE_INPUTS)("the test inputs name %s", (glob) => {
    expect(config.tasks["test"]?.inputs).toContain(glob);
  });

  it("the closing NUL input is the last of the test inputs", () => {
    expect(config.tasks["test"]?.inputs?.at(-1)).toBe("!$TURBO_ROOT$/**/NUL");
  });

  it("leaves env and dependsOn to the root configuration", () => {
    expect(config.tasks["test"]?.env).toBeUndefined();
    expect(config.tasks["test"]?.dependsOn).toBeUndefined();
  });
});

describe("the root test script and the lockfile's formatting", () => {
  it("pnpm test runs turbo with --continue=dependencies-successful, so a red package never cancels the others", () => {
    const root = JSON.parse(readFileSync(resolve(monorepoRoot, "package.json"), "utf-8")) as {
      scripts: Record<string, string>;
    };
    expect(root.scripts["test"]).toBe("turbo run test --continue=dependencies-successful");
  });

  it("pnpm-lock.yaml is outside prettier's scope", () => {
    const ignored = readFileSync(resolve(monorepoRoot, ".prettierignore"), "utf-8").split(/\r?\n/);
    expect(ignored).toContain("pnpm-lock.yaml");
  });

  it("the build ledger is outside prettier's scope", () => {
    const ignored = readFileSync(resolve(monorepoRoot, ".prettierignore"), "utf-8").split(/\r?\n/);
    expect(ignored).toContain(".superpowers/");
  });

  it("the root vitest config refuses to load: a package's suite runs from its own config", async () => {
    const path = resolve(monorepoRoot, "vitest.config.ts");
    await expect(import(pathToFileURL(path).href)).rejects.toThrow(
      'No suite runs from the root: run "pnpm test", or "pnpm --filter <package> test" for one package.',
    );
    expect(stripSource(readFileSync(path, "utf-8")).code).not.toContain("projects");
  });

  it("test:coverage runs each package's own test script, so it never reaches the root config", () => {
    const root = JSON.parse(readFileSync(resolve(monorepoRoot, "package.json"), "utf-8")) as {
      scripts: Record<string, string>;
    };
    expect(root.scripts["test:coverage"]).toBe(
      "pnpm -r --workspace-concurrency=1 --if-present test --coverage",
    );
  });
});

describe("the root build names itself", () => {
  it("pnpm build removes the stamp, runs turbo, and writes the stamp only after turbo ended with success", () => {
    const root = JSON.parse(readFileSync(resolve(monorepoRoot, "package.json"), "utf-8")) as {
      scripts: Record<string, string>;
    };
    expect(root.scripts["build"]).toBe(
      "node packages/cli/scripts/stamp-build.mjs --clear && turbo run build && node packages/cli/scripts/stamp-build.mjs",
    );
  });

  it("git ignores the stamp, so it moves no turbo hash", () => {
    const ignored = readFileSync(resolve(monorepoRoot, ".gitignore"), "utf-8").split(/\r?\n/);
    expect(ignored).toContain("packages/cli/build-stamp.json");
  });
});

describe("ciTestEnvNames reads a test step's own env and every $GITHUB_ENV export form", () => {
  it.each([
    [
      "a `run: |` test step's env",
      [
        "      - name: Test",
        "        env:",
        "          HARPOC_A: x",
        "        run: |",
        "          pnpm test",
      ],
      ["HARPOC_A"],
    ],
    [
      "an unquoted `>> $GITHUB_ENV` export",
      ['          echo "HARPOC_B=1" >> $GITHUB_ENV'],
      ["HARPOC_B"],
    ],
    ["an unquoted assignment", ['          echo HARPOC_C=1 >> "$GITHUB_ENV"'], ["HARPOC_C"]],
    [
      "control: a non-test step's env is not collected",
      ["      - name: Build", "        env:", "          HARPOC_D: x", "        run: pnpm build"],
      [],
    ],
    [
      "a braced ${GITHUB_ENV} export",
      ['          echo "HARPOC_E=1" >> "${GITHUB_ENV}"'],
      ["HARPOC_E"],
    ],
    [
      "control: a commented-out pnpm test does not make a test step",
      [
        "      - name: Build",
        "        env:",
        "          HARPOC_F: x",
        "        # pnpm test",
        "        run: pnpm build",
      ],
      [],
    ],
  ])("%s", (_label, lines, expected) => {
    expect(ciTestEnvNames(lines.join("\n"))).toEqual(expected);
  });
});

// pnpm runs a dependency's install script only where the workspace allows it
// — onlyBuiltDependencies under pnpm 10 (the pinned packageManager),
// allowBuilds under pnpm 11 — and both allow argon2 alone: better-sqlite3 13
// loads its prebuilt binary with its script refused (thesis 05 and its dated
// correction).
describe("install-time build scripts", () => {
  const workspaceYaml = readFileSync(resolve(monorepoRoot, "pnpm-workspace.yaml"), "utf-8");

  it("onlyBuiltDependencies names argon2 alone", () => {
    const names = yamlBlock(workspaceYaml, "onlyBuiltDependencies").map((l) => {
      const entry = /^ {2}- ([^\s#]+)\s*$/.exec(l);
      expect(entry, `onlyBuiltDependencies line ${JSON.stringify(l)}`).not.toBeNull();
      return entry?.[1];
    });
    expect(names).toEqual(["argon2"]);
  });

  it("allowBuilds allows argon2 alone and refuses better-sqlite3", () => {
    const verdicts = new Map<string, boolean>();
    for (const l of yamlBlock(workspaceYaml, "allowBuilds")) {
      const verdict = /^ {2}([^\s:#]+): (true|false)\s*$/.exec(l);
      expect(verdict, `allowBuilds line ${JSON.stringify(l)}`).not.toBeNull();
      verdicts.set(verdict?.[1] as string, verdict?.[2] === "true");
    }
    expect([...verdicts].filter(([, allowed]) => allowed).map(([name]) => name)).toEqual([
      "argon2",
    ]);
    expect(verdicts.get("better-sqlite3")).toBe(false);
  });
});

// The patched mongodb driver: core pins one version, which keeps Dependabot's
// re-resolution of the workspace on it, and the patch's key is a range, so a
// version inside it takes the patch and a hunk that no longer applies fails the
// install. Each setting below would let an unpatched driver install; pnpm reads
// them from pnpm-workspace.yaml and from the root manifest's pnpm field, and
// allowNonAppliedPatches as allowUnusedPatches' old name.
const PATCH_ESCAPES = ["allowUnusedPatches", "allowNonAppliedPatches", "ignorePatchFailures"];

describe("the patched mongodb driver's hold", () => {
  const workspaceYaml = readFileSync(resolve(monorepoRoot, "pnpm-workspace.yaml"), "utf-8");

  it("core pins mongodb at one exact version inside the caret range of its patch's key", () => {
    const core = JSON.parse(
      readFileSync(resolve(monorepoRoot, "packages", "core", "package.json"), "utf-8"),
    ) as { dependencies: Record<string, string> };
    const pinned = core.dependencies["mongodb"] as string;
    expect(pinned).toMatch(EXACT_VERSION);
    const keys = yamlBlock(workspaceYaml, "patchedDependencies")
      .map((l) => {
        const entry = /^ {2}"?([^\s"#]+?)"?: \S+\s*$/.exec(l);
        expect(entry, `patchedDependencies line ${JSON.stringify(l)}`).not.toBeNull();
        return entry?.[1] as string;
      })
      .filter((key) => /^mongodb(@|$)/.test(key));
    expect(keys).toHaveLength(1);
    const range = /^mongodb@(\^\d+\.\d+\.\d+)$/.exec(keys[0] as string)?.[1];
    expect(range, `the patch's key ${JSON.stringify(keys[0])}`).toBeDefined();
    expect(insideCaret(pinned, range as string)).toBe(true);
  });

  it("pnpm-workspace.yaml sets none of allowUnusedPatches, allowNonAppliedPatches and ignorePatchFailures", () => {
    const set = workspaceYaml
      .split(/\r?\n/)
      .filter((l) => new RegExp(`^\\s*"?(${PATCH_ESCAPES.join("|")})"?\\s*:`).test(l));
    expect(set).toEqual([]);
  });

  it("the root package.json's pnpm field sets none of them", () => {
    const root = JSON.parse(readFileSync(resolve(monorepoRoot, "package.json"), "utf-8")) as {
      pnpm?: Record<string, unknown>;
    };
    expect(Object.keys(root.pnpm ?? {}).filter((key) => PATCH_ESCAPES.includes(key))).toEqual([]);
  });
});

describe("insideCaret reads an exact version against a caret range", () => {
  it.each([
    ["the floor itself", "7.9.0", "^7.9.0", true],
    ["a later minor", "7.10.0", "^7.9.0", true],
    ["a later patch", "7.9.1", "^7.9.0", true],
    ["control: below the floor", "7.8.9", "^7.9.0", false],
    ["control: the next major", "8.0.0", "^7.9.0", false],
    ["control: a range is no exact version", "^7.9.0", "^7.9.0", false],
    ["control: an exact key is no range", "7.9.0", "7.9.0", false],
  ])("%s", (_label, version, range, expected) => {
    expect(insideCaret(version, range)).toBe(expected);
  });
});

describe("yamlBlock reads one top-level key's lines", () => {
  it.each([
    ["stops at the next top-level key", ["a:", "  - x", "b:", "  - y"], "a", ["  - x"]],
    [
      "skips comments and blank lines inside the block",
      ["a:", "  # note", "", "  x: true"],
      "a",
      ["  x: true"],
    ],
    ["an absent key reads as an empty block", ["a:", "  - x"], "b", []],
    ["control: a flow-style value is not a block", ["a: [x]", "b:", "  - y"], "a", []],
  ])("%s", (_label, lines, key, expected) => {
    expect(yamlBlock(lines.join("\n"), key)).toEqual(expected);
  });
});

// Thesis 04 — Argon2id through the argon2 binding is the only third-party
// code performing cryptographic operations, every other primitive
// node:crypto. The denylist names the crypto-implementing packages a manifest
// could pull in instead; argon2 is the one allowed, declared by core alone.
// The claim is the vault process's: ssh2, core's test-only devDependency (the
// SSH server of ssh-live-auth.test.ts), is not on the list.
const CRYPTO_DENYLIST = [
  "node-forge",
  "tweetnacl",
  "sodium-native",
  "libsodium-wrappers",
  "bcrypt",
  "bcryptjs",
  "crypto-js",
  "elliptic",
  "jsrsasign",
  "node-rsa",
  "openpgp",
] as const;

/** Every `<manifest> <block>` declaring `name`, over the root and every package manifest. */
function declarationsOf(name: string): string[] {
  return MANIFESTS.flatMap((path) => {
    const manifest = JSON.parse(readFileSync(resolve(monorepoRoot, path), "utf-8")) as Record<
      string,
      Record<string, unknown> | undefined
    >;
    return DEPENDENCY_BLOCKS.filter((block) => Object.hasOwn(manifest[block] ?? {}, name)).map(
      (block) => `${path} ${block}`,
    );
  });
}

describe("no third-party crypto library beside argon2", () => {
  it.each(CRYPTO_DENYLIST)("no manifest declares %s", (name) => {
    expect(declarationsOf(name)).toEqual([]);
  });

  it("argon2 is declared once, in core's dependencies", () => {
    expect(declarationsOf("argon2")).toEqual(["packages/core/package.json dependencies"]);
  });
});

describe("the web UI builds without the preact preset", () => {
  it("no manifest declares @preact/preset-vite, and the lock holds neither domutils nor css-what", () => {
    const locked = readFileSync(resolve(monorepoRoot, "pnpm-lock.yaml"), "utf-8")
      .split(/\r?\n/)
      .flatMap((line) => /^ {2}'?((?:@[^/\s]+\/)?[^@/\s']+)@\S+:/.exec(line)?.[1] ?? []);
    expect(locked).toContain("preact");
    expect({
      declared: declarationsOf("@preact/preset-vite"),
      locked: locked.filter((name) => ["domutils", "css-what"].includes(name)),
    }).toEqual({ declared: [], locked: [] });
  });
});

/** The node range every manifest declares: from the first release of the 24 line, of those run from 24.19.0 on, on which nothing asked about a malformed EC key ended the process, for the keys and questions tried, and from the first 26 without the `JSON.parse` flaw (CVE-2026-143945). */
const NODE_RANGE = "^24.21.0 || >=26.15.1";

type Manifest = {
  name: string;
  version: string;
  engines?: { node?: string };
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

function manifestIn(dir: string): Manifest {
  return JSON.parse(readFileSync(resolve(dir, "package.json"), "utf-8")) as Manifest;
}

/** Where node finds the package `name` from the package directory `from`: the first `node_modules` that holds it on the way up inside the monorepo, followed through pnpm's links; null where none does. */
function installedAt(from: string, name: string): string | null {
  for (let dir = from; dir.startsWith(monorepoRoot); dir = dirname(dir)) {
    if (basename(dir) === "node_modules") continue;
    const at = resolve(dir, "node_modules", name);
    if (existsSync(resolve(at, "package.json"))) return realpathSync(at);
    if (dir === monorepoRoot) break;
  }
  return null;
}

/** Every installed package the manifests' `dependencies` and `optionalDependencies` reach, transitively, once each by its `name@version` with its `engines.node`; a required one that is not installed is listed in `missing`, an optional one this platform skipped is not. */
function runtimeClosure(): { packages: Map<string, string | undefined>; missing: string[] } {
  const packages = new Map<string, string | undefined>();
  const missing: string[] = [];
  const seen = new Set<string>();
  const queue = MANIFESTS.map((path) => dirname(resolve(monorepoRoot, path)));
  while (queue.length > 0) {
    const dir = queue.shift() as string;
    const manifest = manifestIn(dir);
    const optional = Object.keys(manifest.optionalDependencies ?? {});
    for (const name of [...Object.keys(manifest.dependencies ?? {}), ...optional]) {
      if (name.startsWith("@harpoc/")) continue;
      const at = installedAt(dir, name);
      if (at === null) {
        if (!optional.includes(name)) missing.push(`${name} (of ${manifest.name})`);
        continue;
      }
      if (seen.has(at)) continue;
      seen.add(at);
      const dependency = manifestIn(at);
      packages.set(`${dependency.name}@${dependency.version}`, dependency.engines?.node);
      queue.push(at);
    }
  }
  return { packages, missing };
}

function workflowText(workflow: string): string {
  return readFileSync(resolve(monorepoRoot, ".github", "workflows", workflow), "utf-8");
}

/** The lines of ci.yml's job `jobId`, read as text; empty where the job is not where it stands. */
function ciJobLines(jobId: string): string[] {
  const lines = workflowText("ci.yml").split(/\r?\n/);
  const jobAt = lines.indexOf(`  ${jobId}:`);
  if (jobAt < 0) return [];
  const rest = lines.slice(jobAt + 1);
  const end = rest.findIndex((line) => /^ {0,2}\S/.test(line));
  return end < 0 ? rest : rest.slice(0, end);
}

/** An action's bump is no test edit. */
function jobStepLines(lines: string[]): string[] {
  return lines
    .slice(lines.indexOf("    steps:") + 1)
    .map((line) => line.replace(/^( {6}- uses: [^@\s]+)@.*$/, "$1"));
}

/** The first `<key>: [...]` among a job's lines; empty where there is none. */
function inlineList(lines: string[], key: string): string[] {
  for (const line of lines) {
    const list = /^\s+([\w-]+): \[(.*)\]\s*$/.exec(line);
    if (list?.[1] === key) return (list[2] as string).split(",").map((value) => value.trim());
  }
  return [];
}

/** The matrix of ci.yml's `build-and-test` job, read as text: its two lists, the `include:` legs, each by its attributes, and in `unread` every other line of it but a comment. */
function buildMatrix(): {
  systems: string[];
  nodes: string[];
  include: Array<Record<string, string>>;
  unread: string[];
} {
  const job = ciJobLines("build-and-test");
  const matrixAt = job.indexOf("      matrix:");
  const rest = matrixAt < 0 ? [] : job.slice(matrixAt + 1);
  const lines = rest.slice(
    0,
    rest.findIndex((line) => /^ {0,6}\S/.test(line)),
  );
  const include: Array<Record<string, string>> = [];
  const unread: string[] = [];
  for (const line of lines) {
    const leg = /^ {10}- \{ (.*) \}$/.exec(line);
    if (leg) {
      const pairs = (leg[1] as string).split(", ").map((pair) => pair.split(": "));
      include.push(Object.fromEntries(pairs) as Record<string, string>);
    } else if (!/^ {8}(?:(?:os|node-version): \[.*\]|include:)$|^\s*#/.test(line)) {
      unread.push(line);
    }
  }
  return {
    systems: inlineList(lines, "os"),
    nodes: inlineList(lines, "node-version"),
    include,
    unread,
  };
}

/** The value of every `node-version:` line of the workflow file `workflow`, read as text. */
function workflowNodes(workflow: string): string[] {
  return [...workflowText(workflow).matchAll(/^\s+node-version: (.+)$/gm)].map((match) =>
    (match[1] as string).trim(),
  );
}

const RUNTIME_CLOSURE = runtimeClosure();
const DEV_DEPENDENCIES = MANIFESTS.flatMap((path) =>
  Object.keys(manifestIn(dirname(resolve(monorepoRoot, path))).devDependencies ?? {})
    .filter((name) => !name.startsWith("@harpoc/"))
    .map((name) => [path, name] as const),
);

describe("the node floor", () => {
  const declaredRange = (): string => manifestIn(monorepoRoot).engines?.node as string;
  const installedEngines = (path: string, name: string): string | undefined => {
    const at = installedAt(dirname(resolve(monorepoRoot, path)), name);
    expect(at, `${name} is installed for ${path}`).not.toBeNull();
    return manifestIn(at as string).engines?.node;
  };

  it.each(MANIFESTS)(`%s declares engines.node ${NODE_RANGE}`, (path) => {
    expect(manifestIn(dirname(resolve(monorepoRoot, path))).engines?.node).toBe(NODE_RANGE);
  });

  it("ci.yml's build-and-test runs 24 and 26 on three systems and both floors of the range on ubuntu, and each ubuntu leg has one userns route", () => {
    const { systems, nodes, include, unread } = buildMatrix();
    expect(unread).toEqual([]);
    expect(systems).toEqual(["ubuntu-latest", "windows-latest", "macos-latest"]);
    expect(nodes).toEqual(["24", "26"]);
    expect(include.map((leg) => [leg["os"], leg["node-version"], leg["userns"]])).toEqual([
      ["ubuntu-latest", "24", "sysctl"],
      ["ubuntu-latest", "26", "apparmor"],
      ["ubuntu-latest", "24.21.0", "apparmor"],
      ["ubuntu-latest", "26.15.1", "sysctl"],
    ]);
    expect(
      include.filter((leg) => leg["floor"] === "true").map((leg) => leg["node-version"]),
    ).toEqual(NODE_RANGE.split("||").map((alternative) => minVersion(alternative.trim())?.version));
  });

  it("one leg of ci.yml's build-and-test, ubuntu on node 24, carries openssh: pq, which gives it the pinned OpenSSH and the openssh-pq tier; no other leg has the attribute", () => {
    expect(
      buildMatrix().include.flatMap((leg) =>
        leg["openssh"] === undefined ? [] : [[leg["os"], leg["node-version"], leg["openssh"]]],
      ),
    ).toEqual([["ubuntu-latest", "24", "pq"]]);
  });

  it("ci.yml's build-and-test asks setup-node for the newest release of a major, not for the one the runner's image has cached", () => {
    const lines = ciJobLines("build-and-test");
    const stepAt = lines.findIndex((line) => line.startsWith("      - uses: actions/setup-node@"));
    expect(stepAt).toBeGreaterThan(-1);
    const rest = lines.slice(stepAt + 1);
    const step = rest.slice(
      0,
      rest.findIndex((line) => line.startsWith("      - ")),
    );
    expect(step).toContain("          check-latest: true");
  });

  it("e2e.yml and release.yml run node 24", () => {
    expect(workflowNodes("e2e.yml")).toEqual(["24", "24", "24"]);
    expect(workflowNodes("release.yml")).toEqual(["24"]);
  });

  it("finds undici among more than fifty installed runtime dependencies, and every required one installed", () => {
    expect(RUNTIME_CLOSURE.missing).toEqual([]);
    expect(RUNTIME_CLOSURE.packages.size).toBeGreaterThan(50);
    expect([...RUNTIME_CLOSURE.packages.keys()].some((key) => key.startsWith("undici@"))).toBe(
      true,
    );
  });

  it.each([...RUNTIME_CLOSURE.packages])(
    "the runtime dependency %s admits the root's range by its engines.node (%s)",
    (key, engines) => {
      const range = declaredRange();
      expect(engines === undefined || subset(range, engines), `${key}: ${engines}`).toBe(true);
    },
  );

  it.each(DEV_DEPENDENCIES)(
    "%s's devDependency %s admits the root's range by its engines.node",
    (path, name) => {
      const engines = installedEngines(path, name);
      const range = declaredRange();
      expect(engines === undefined || subset(range, engines), `${name}: ${engines}`).toBe(true);
    },
  );
});

/** The two packages whose `dist/index.js` is a binary: a stub that loads the program behind its own last resort. */
const BINARY_PACKAGES = ["cli", "mcp-server"] as const;
/** Below each floor of NODE_RANGE, the floors, the 25 line it leaves out, above, and a prerelease of each, each with its answer. */
const NODE_VERSIONS: Array<[version: string, inRange: boolean]> = [
  ["18.20.0", false],
  ["22.24.0", false],
  ["24.20.0", false],
  ["24.21.0-rc.1", false],
  ["24.21.0", true],
  ["24.24.0", true],
  ["25.9.0", false],
  ["26.0.0", false],
  ["26.13.1", false],
  ["26.15.0", false],
  ["26.15.1-rc.1", false],
  ["26.15.1", true],
  ["26.16.0", true],
  ["27.0.0-alpha.0.3.0", false],
  ["27.0.0-nightly20261224a1b2c3d4e5", false],
  ["27.0.0", true],
];
/** What `process.versions.openssl` can hold, each with whether it is OpenSSL 3.5 or later: nothing, a library that is no OpenSSL (node's `0.0.0`), a fork's suffix, and minors that sort before 5 as text. */
const OPENSSL_VERSIONS: Array<[version: string | undefined, enough: boolean]> = [
  [undefined, false],
  ["0.0.0", false],
  ["1.1.1w", false],
  ["3.0.15+quic", false],
  ["3.4.9", false],
  ["3.5.0", true],
  ["3.5.5", true],
  ["3.10.1", true],
  ["4.0.0", true],
];
/** What the two binaries name of an error their program does not load by: four codes node gives a failed load, three it gives a failed file access. */
const LOAD_CODES = [
  "ERR_MODULE_NOT_FOUND",
  "MODULE_NOT_FOUND",
  "ERR_DLOPEN_FAILED",
  "ERR_PACKAGE_PATH_NOT_EXPORTED",
  "EACCES",
  "ENOENT",
  "EMFILE",
];
const NEED =
  "Harpoc needs Node.js 24.21 or later on the 24 line, or 26.15.1 or later, with OpenSSL 3.5 or later";
const STATIC_IMPORT = /^\s*(?:(?:import|export)\b[^;(]*?\bfrom\s*|import\s*)"([^"]+)"/gm;
/** Syntax a node far below the range does not parse: in a stub it would come before the refusal. A stub has no use for an `await`, so none is allowed, top-level or not. */
const NEWER_THAN_THE_STUB: Array<[label: string, pattern: RegExp]> = [
  ["await", /\bawait\b/],
  ["?.", /\?\./],
  ["??", /\?\?/],
];

function packageText(pkg: string, path: string): string {
  return readFileSync(resolve(monorepoRoot, "packages", pkg, path), "utf8");
}

/** The suites, by their path in core, of its two guards of an EC key (`withPkcs8`, `ecPublicKeyOf`) and of what asks node about one behind them. */
const EC_KEY_GUARD_SUITES = [
  "src/crypto/pkcs8.test.ts",
  "src/crypto/private-key.test.ts",
  "src/crypto/public-key.test.ts",
  "src/crypto/request-key.test.ts",
  "src/injection/ssh-agent/key-descriptor.test.ts",
  "src/injection/ssh-agent/key-import.test.ts",
  "src/injection/ssh-agent/key-loader.test.ts",
];

/** The nodes of ci.yml's `below-floor` job, the arguments of each `run(…)` its step makes, the names it holds equal to `refused` and the job's lines; all empty where the job is not where it stands. */
function belowFloorJob(): { nodes: string[]; runs: string[]; compared: string[]; lines: string[] } {
  const lines = ciJobLines("below-floor");
  const captures = (pattern: RegExp): string[] =>
    lines.flatMap((line) => pattern.exec(line)?.[1] ?? []);
  return {
    nodes: inlineList(lines, "node-version"),
    runs: captures(/^ {10}const \w+ = run\((.*)\);$/),
    compared: captures(/^ {10}deepStrictEqual\((\w+), refused\);$/),
    lines,
  };
}

describe("the binaries' node range", () => {
  it("cli and mcp-server hold one node-range.ts, byte for byte", () => {
    expect(packageText("mcp-server", "src/node-range.ts")).toBe(
      packageText("cli", "src/node-range.ts"),
    );
  });

  it("cli and mcp-server hold one load-code.ts: the seven codes, then the file byte for byte", async () => {
    const listOf = async (pkg: string): Promise<readonly string[]> =>
      (
        (await import(
          pathToFileURL(resolve(monorepoRoot, "packages", pkg, "src", "load-code.ts")).href
        )) as { LOAD_CODES: readonly string[] }
      ).LOAD_CODES;
    const lists = Object.fromEntries(
      await Promise.all(BINARY_PACKAGES.map(async (pkg) => [pkg, await listOf(pkg)] as const)),
    );
    expect(lists).toEqual({ cli: LOAD_CODES, "mcp-server": LOAD_CODES });
    expect(packageText("mcp-server", "src/load-code.ts")).toBe(
      packageText("cli", "src/load-code.ts"),
    );
  });

  it.each(BINARY_PACKAGES)(
    `%s's inNodeRange answers by the table, and semver does for ${NODE_RANGE}`,
    async (pkg) => {
      const { inNodeRange } = (await import(
        pathToFileURL(resolve(monorepoRoot, "packages", pkg, "src", "node-range.ts")).href
      )) as { inNodeRange: (version: string) => boolean };
      expect(NODE_VERSIONS.map(([v]) => [v, inNodeRange(v)])).toEqual(NODE_VERSIONS);
      expect(NODE_VERSIONS.map(([v]) => [v, satisfies(v, NODE_RANGE)])).toEqual(NODE_VERSIONS);
    },
  );

  it.each(BINARY_PACKAGES)(
    "%s's nodeRefusal asks for the range and for OpenSSL 3.5",
    async (pkg) => {
      const { hasOpenSsl35, nodeRefusal } = (await import(
        pathToFileURL(resolve(monorepoRoot, "packages", pkg, "src", "node-range.ts")).href
      )) as {
        hasOpenSsl35: (version: string | undefined) => boolean;
        nodeRefusal: (node: string, openssl: string | undefined) => string | null;
      };
      expect(OPENSSL_VERSIONS.map(([v]) => [v, hasOpenSsl35(v)])).toEqual(OPENSSL_VERSIONS);
      expect(nodeRefusal("24.21.0", "3.5.0")).toBeNull();
      expect(nodeRefusal("24.20.0", "3.5.7")).toBe(
        `Error: ${NEED}; this is v24.20.0 with OpenSSL 3.5.7\n`,
      );
      expect(nodeRefusal("24.21.0", "3.0.15")).toBe(
        `Error: ${NEED}; this is v24.21.0 with OpenSSL 3.0.15\n`,
      );
      expect(nodeRefusal("24.21.0", undefined)).toBe(
        `Error: ${NEED}; this is v24.21.0 without OpenSSL\n`,
      );
      expect(nodeRefusal("27.0.0-alpha.0.3.0", "3.5.5")).toBe(
        `Error: ${NEED}; this is v27.0.0-alpha.0.3.0 with OpenSSL 3.5.5\n`,
      );
    },
  );

  it.each(
    BINARY_PACKAGES.flatMap((pkg) => [
      [pkg, "src/index.ts", ["./load-code.js", "./node-range.js"]] as const,
      [pkg, "dist/index.js", ["./load-code.js", "./node-range.js"]] as const,
      [pkg, "src/load-code.ts", []] as const,
      [pkg, "dist/load-code.js", []] as const,
      [pkg, "src/node-range.ts", []] as const,
      [pkg, "dist/node-range.js", []] as const,
    ]),
  )(
    "%s's %s imports %j statically and holds no syntax a node far below the range does not parse",
    (pkg, path, imports) => {
      const { code, uncommented } = stripSource(packageText(pkg, path));
      expect([...uncommented.matchAll(STATIC_IMPORT)].map((match) => match[1])).toEqual(imports);
      expect(uncommented).not.toMatch(/["'`]node:/);
      expect(NEWER_THAN_THE_STUB.filter(([, pattern]) => pattern.test(code))).toEqual([]);
    },
  );

  it("ci.yml's below-floor job runs both binaries on three nodes outside the range and holds the refusal's words", async () => {
    const { nodeRefusal } = (await import(
      pathToFileURL(resolve(monorepoRoot, "packages", "cli", "src", "node-range.ts")).href
    )) as { nodeRefusal: (node: string, openssl: string | undefined) => string | null };
    const { nodes, runs, compared, lines } = belowFloorJob();
    expect(nodes).toEqual(["22.14.0", "24.19.0", "24.20.0"]);
    expect(nodes.filter((version) => satisfies(version, NODE_RANGE))).toEqual([]);
    expect(runs).toEqual([
      '"cli", "--version"',
      '"mcp-server", "--vault-dir", dir',
      '"mcp-server", "--url", "http://127.0.0.1:1", "--token-file", token',
    ]);
    expect(compared).toEqual(["cli", "mcp", "bridge"]);
    const need = (nodeRefusal("0.0.0", "0.0.0") as string).split(" v0.0.0")[0] as string;
    expect(lines.includes(`          const need = "${need}";`)).toBe(true);
    const refusedAt = lines.indexOf("          const refused = {");
    expect(lines.slice(refusedAt, refusedAt + 5)).toEqual([
      "          const refused = {",
      "            code: 1,",
      '            stdout: "",',
      "            stderr: `${need} ${process.version} with OpenSSL ${process.versions.openssl}\\n`,",
      "          };",
    ]);
  });

  it("ci.yml's below-floor job runs core's suites of the EC key guards on 24.19.0 alone, between the build and the comparison, each a file that exists", () => {
    const steps = jobStepLines(ciJobLines("below-floor"));
    const builtAt = steps.indexOf("      - run: pnpm build");
    expect(builtAt).toBeGreaterThan(-1);
    expect(steps.slice(builtAt + 1, builtAt + 5)).toEqual([
      "      - name: Run the rows of the two EC key guards on the node that ends its process where one is missing",
      "        if: matrix.node-version == '24.19.0'",
      `        run: pnpm --filter @harpoc/core test ${EC_KEY_GUARD_SUITES.join(" ")}`,
      "      - name: Compare the exit code and both streams of the two binaries with the refusal",
    ]);
    expect(
      EC_KEY_GUARD_SUITES.filter(
        (path) => !existsSync(resolve(monorepoRoot, "packages", "core", path)),
      ),
    ).toEqual([]);
  });
});

function productSources(packages: readonly string[]): string[] {
  return packages.flatMap((pkg) =>
    sourceFiles(pkg)
      .filter((file) => !/\.test\.tsx?$/.test(file) && !file.split("/").includes("__fixtures__"))
      .map((file) => `packages/${pkg}/${file}`),
  );
}

const OUTSIDE_PART_SITES = [
  "packages/core/src/injection/output-sanitizer.ts",
  "packages/shared/src/error-text.ts",
];
const OUTSIDE_PART_NAME = /(?<![\w$])outsidePart(?![\w$])/;

/** The source a line is planted in: it names no outsidePart, reads no caught error's text, puts no code into a text, takes no global fetch, makes no Agent and imports no dial. */
const PLANT_HOST = "packages/cli/src/commands/lock.ts";

/** The host's text with `line` appended on its own line. */
function plantedSource(line: string): string {
  return `${readFileSync(resolve(monorepoRoot, PLANT_HOST), "utf8")}\n${line}\n`;
}

describe("an error text's outside part", () => {
  it("only core's sanitizer and shared's error-text name outsidePart in code, a member access included", () => {
    const sources = productSources(WORKSPACE);
    const callers = sources
      .filter((path) =>
        OUTSIDE_PART_NAME.test(stripSource(readFileSync(resolve(monorepoRoot, path), "utf8")).code),
      )
      .sort();
    expect(callers).toContain("packages/core/src/injection/output-sanitizer.ts");
    expect(callers.filter((path) => !OUTSIDE_PART_SITES.includes(path))).toEqual([]);
  });

  it("a member access of outsidePart planted in a copy of a source is seen", () => {
    expect(
      OUTSIDE_PART_NAME.test(
        stripSource(plantedSource("const text = parts.outsidePart(raw);")).code,
      ),
    ).toBe(true);
  });
});

/**
 * Where a product source asks node what names a key, by file: its details, itself or through
 * `publicKeyDescriptorOf`, or its JWK; and where it asks for a signature in the raw form, or holds one
 * so written against a key. On Node 24.19.0 the process ends where an EC key that node cannot write is
 * asked for any of them, on 24.20.0 at a JWK, so each key comes there behind one of core's two guards,
 * `privateKeyFromPem` and `describePublicKey`, or is one the vault has made itself.
 */
const KEY_NAMED_AT: Record<string, string[]> = {
  // The account key `accountClient` made in the same issuance.
  "packages/cert-manager/src/cert-manager.ts": [
    "publicKeyDescriptorOf(createPrivateKey(accountKeyPem)),",
  ],
  // `loadKey`'s, through `privateKeyFromPem`: the signature of an EC key, and the JWK of no RSA key.
  "packages/cert-manager/src/acme/jws.ts": [
    '? sign(hash, signingInput, { key, dsaEncoding: "ieee-p1363" })',
    'return publicKey.export({ format: "jwk" }) as Record<string, unknown>;',
  ],
  // `buildCsr`'s and `caSigner`'s, through `privateKeyFromPem`, or a pair made in `createCa`; no RSA key's.
  "packages/cert-manager/src/signature-algorithms.ts": [
    'if (type === "ec") return ECDSA_BY_CURVE.get(key.asymmetricKeyDetails?.namedCurve ?? "");',
  ],
  // `caSigner`'s, through `privateKeyFromPem`, of an EC or an ML-DSA type alone.
  "packages/cert-manager/src/x509-issuer.ts": [
    'const label = isTaken ? keyAlgorithmLabel(publicKeyDescriptorOf(key)) : "";',
  ],
  // The key `caSigner` answers, of one of its three kinds.
  "packages/egress-proxy/src/ca.ts": [
    'const postQuantum = keyClassOf(publicKeyDescriptorOf(signer.key)) === "post-quantum";',
  ],
  // The guard itself: an EC key behind `ecPublicKeyOf`, two such keys in the comparison beside it, and
  // a type neither EC nor RSA.
  "packages/core/src/crypto/public-key.ts": [
    "const [curve, other] = keys.map((key) => key.asymmetricKeyDetails?.namedCurve);",
    'if (type === "ec") return publicKeyDescriptorOf(ecPublicKeyOf(key));',
    "return publicKeyDescriptorOf(key);",
  ],
  // A PEM's key behind `withPkcs8`; a container's, whose point is derived from its scalar. The
  // signature is that of a key so loaded.
  "packages/core/src/injection/ssh-agent/key-loader.ts": [
    'return createPublicKey(key).export({ format: "jwk" }) as Record<string, string>;',
    "? unsupportedCurve(key.asymmetricKeyDetails?.namedCurve)",
    'const rs = cryptoSign(ec.hash, data, { key, dsaEncoding: "ieee-p1363" });',
    'const named = key.asymmetricKeyDetails?.namedCurve ?? "";',
  ],
  // A host key made of a JWK of the two coordinates its blob names, which can name no point at
  // infinity.
  "packages/core/src/injection/ssh-agent/session-bind.ts": [
    'rs !== null && cryptoVerify(curve.hash, data, { key, dsaEncoding: "ieee-p1363" }, rs)',
  ],
  // The definition, which reads what it is handed.
  "packages/shared/src/key-class.ts": [
    "export function publicKeyDescriptorOf(key: {",
    "asymmetricKeyDetails?: { namedCurve?: string; modulusLength?: number };",
    "curve: key.asymmetricKeyDetails?.namedCurve,",
    "bits: key.asymmetricKeyDetails?.modulusLength,",
  ],
};
const KEY_NAMING =
  /(?<![\w$])asymmetricKeyDetails(?![\w$])|(?<![\w$])publicKeyDescriptorOf(?![\w$])|\.export\(\s*\{[^{}]*(["'`])jwk\1|(?<![\w$])dsaEncoding(?![\w$])/g;
/**
 * Where a product source hands node a private key to read, by file. A text that a caller gives or
 * the store holds is read by `privateKeyFromPem` or the SSH key loader alone, which tell a PEM key's
 * type and length before node: a new line is judged, then stands here with its reason. The row sees
 * the name `createPrivateKey` alone: not the function imported under another name, nor a key's text
 * handed to `createPublicKey`, `sign` or a TLS context, which node reads too.
 */
const PRIVATE_KEY_READ_AT: Record<string, string[]> = {
  // The account key `accountClient` made in the same issuance: no caller's text and none of the store.
  "packages/cert-manager/src/cert-manager.ts": [
    "publicKeyDescriptorOf(createPrivateKey(accountKeyPem)),",
  ],
  // `takePemKey`'s two, which both readers share: the DER of a block whose type and length were
  // told, and once its key is judged a text of the reader's own, the caller's up to that block behind
  // a block of no key.
  "packages/core/src/crypto/pem-key.ts": [
    'return createPrivateKey({ key: der, format: "der", type });',
    'const key = createPrivateKey({ key: text, format: "pem" });',
  ],
  // An encrypted text of the operator's own, at the CLI; the key is asked for its DER alone.
  "packages/core/src/injection/ssh-agent/key-import.ts": [
    "return withPkcs8(createPrivateKey({ key: material, passphrase }), derToPkcs8Pem);",
  ],
  // An OpenSSH container's Ed25519 seed or a hybrid key's two, each of its fixed length behind a
  // fixed head: no key text.
  "packages/core/src/injection/ssh-agent/composite-key.ts": [
    'return createPrivateKey({ key: der, format: "der", type: "pkcs8" });',
  ],
  // An OpenSSH container's RSA or EC key, as a JWK of fields whose lengths and range the loader
  // holds first.
  "packages/core/src/injection/ssh-agent/key-loader.ts": ["return createPrivateKey({"],
};
const PRIVATE_KEY_READING = /(?<![\w$])createPrivateKey(?![\w$])/g;
const NAMED_IMPORT_LINE =
  /^(?:import\s*\{[^}]*\}\s*from[^;]*|import\s[^;]*|export\s*\{[^}]*\}[^;]*);$/gm;

/** The lines of a source that hold what the pattern finds, trimmed, in order; an import of the name is none. */
function linesWith(pattern: RegExp, source: string): string[] {
  const { uncommented } = stripSource(source);
  const code = uncommented.replace(NAMED_IMPORT_LINE, (line) => line.replace(/[^\n]/g, " "));
  return linesAt(
    code,
    [...code.matchAll(pattern)].map((match) => match.index),
  );
}

/** The lines that ask what names a key, or hand on what asks it. */
const keyNamings = (source: string): string[] => linesWith(KEY_NAMING, source);

/** The lines that hand node a private key to read, or hand on what does. */
const privateKeyReadings = (source: string): string[] => linesWith(PRIVATE_KEY_READING, source);

/** What a reading finds in the product sources, by file. */
function foundInProduct(linesOf: (source: string) => string[]): Record<string, string[]> {
  return Object.fromEntries(
    productSources(PACKAGES)
      .map((path): [string, string[]] => [
        path,
        linesOf(readFileSync(resolve(monorepoRoot, path), "utf8")),
      ])
      .filter(([, lines]) => lines.length > 0),
  );
}

describe("what names a key", () => {
  it("only the listed lines of a product source ask node for a key's details, a JWK or a signature in the raw form, each behind the guard its entry names", () => {
    expect(foundInProduct(keyNamings)).toEqual(KEY_NAMED_AT);
  });

  it.each([
    "const curve = certificate.publicKey.asymmetricKeyDetails?.namedCurve;",
    "const { asymmetricKeyDetails } = certificate.publicKey;",
    'const details = key["asymmetricKeyDetails"];',
    "const named = publicKeyDescriptorOf(certificate.publicKey);",
    "const describe = publicKeyDescriptorOf;",
    'const jwk = key.export({ format: "jwk" });',
    'const rs = sign("sha256", data, { key, dsaEncoding: "ieee-p1363" });',
    'const holds = verify("sha256", data, { key: host, dsaEncoding }, rs);',
  ])("a line planted in a copy of a source that asks what names a key is listed: %s", (line) => {
    expect(keyNamings(plantedSource(line))).toEqual([line]);
  });

  it.each([
    'import { publicKeyDescriptorOf } from "@harpoc/shared";',
    'const der = key.export({ type: "spki", format: "der" });',
    "const type = key.asymmetricKeyType;",
    'const key = createPublicKey({ key: jwk, format: "jwk" });',
    'const der = sign("sha256", data, key);',
  ])("a line planted in a copy of a source that asks no such thing is not listed: %s", (line) => {
    expect(keyNamings(plantedSource(line))).toEqual([]);
  });
});

describe("what hands node a private key", () => {
  it("only the listed lines of a product source hand node a private key to read through createPrivateKey, the one call the row sees, each of what its entry says", () => {
    expect(foundInProduct(privateKeyReadings)).toEqual(PRIVATE_KEY_READ_AT);
  });

  it.each([
    "const key = createPrivateKey(options.privateKeyPem);",
    "const key = crypto.createPrivateKey({ key: pem });",
    "const make = createPrivateKey;",
  ])("a line planted in a copy of a source that hands node a private key is listed: %s", (line) => {
    expect(privateKeyReadings(plantedSource(line))).toEqual([line]);
  });

  it.each([
    'import { createPrivateKey } from "node:crypto";',
    "const key = privateKeyFromPem(options.privateKeyPem);",
    "const key = createPublicKey(certificate.publicKey);",
  ])("a line planted in a copy of a source that hands it none is not listed: %s", (line) => {
    expect(privateKeyReadings(plantedSource(line))).toEqual([]);
  });
});

/** What a `.subject` is read from, in a source that names X509Certificate, where that is no certificate. */
const SUBJECT_OF_NO_CERTIFICATE: Record<string, string> = {
  o: "an import's options",
  options: "a server start's options",
  row: "a stored row, a certificate's or an issued token's",
};
const INDEXED_SUBJECT_READ = /(?:\?\.)?\[\s*(["'`])subject\1\s*\]/g;
const SUBJECT_READ = /([\w$.?)\]]*?)\??\.subject(?![\w$])/g;
const SUBJECT_DESTRUCTURED = /\{[^{}]*(?<![\w$.])subject(?![\w$])[^{}]*\}\s*=(?![=>])/g;

/** The lines of a source that take a `subject` from anything but a name of `SUBJECT_OF_NO_CERTIFICATE`, by a member or a destructuring, trimmed, in order. */
function certificateSubjectReads(source: string): string[] {
  const { code } = stripSource(source.replace(INDEXED_SUBJECT_READ, ".subject"));
  const reads = [...code.matchAll(SUBJECT_READ)].filter(
    ([, from]) => !Object.hasOwn(SUBJECT_OF_NO_CERTIFICATE, from as string),
  );
  return linesAt(
    code,
    [...reads, ...code.matchAll(SUBJECT_DESTRUCTURED)].map((match) => match.index),
  );
}

describe("a certificate's subject", () => {
  it("a product source that names X509Certificate reads no .subject but through certificateSubjectOf, an import's options (o), a server start's options (options) and a stored row (row) aside", () => {
    const sources = productSources(WORKSPACE)
      .map((path): [string, string] => [path, readFileSync(resolve(monorepoRoot, path), "utf8")])
      .filter(([, source]) => source.includes("X509Certificate"));
    expect(sources.map(([path]) => path)).toContain("packages/core/src/vault-engine.ts");
    const reads = sources.flatMap(([path, source]) =>
      certificateSubjectReads(source).map((line) => `${path}: ${line}`),
    );
    expect(reads).toEqual([]);
  });

  it.each([
    "const name = cert.subject;",
    "const name = new X509Certificate(pem).subject;",
    "const name = (row as X509Certificate).subject;",
    "const name = certificateOf(row).subject;",
    "const name = row.certificate.subject;",
    "const name = cert?.subject ?? issuer;",
    "const { subject, issuer } = cert;",
    "const { subject: name } = new X509Certificate(pem);",
  ])("a read planted in a copy of a source is listed: %s", (line) => {
    expect(certificateSubjectReads(plantedSource(line))).toEqual([line]);
  });

  it("a certificate's subject by its index, planted in a copy of a source, is listed", () => {
    expect(certificateSubjectReads(plantedSource('const name = cert["subject"];'))).toEqual([
      "const name = cert.subject;",
    ]);
  });

  it.each(["const name = o.subject ?? row.subject;", "const names = cert.subjectAltName;"])(
    "a line planted in a copy of a source that reads none is not listed: %s",
    (line) => {
      expect(certificateSubjectReads(plantedSource(line))).toEqual([]);
    },
  );
});

const INDEXED_FETCH = /(?:\?\.)?\[\s*(["'`])fetch\1\s*\]/g;
/** The bare name `fetch` but as a type, an object's key and undici's own import under another name; and the global object's member. */
const GLOBAL_FETCH =
  /(?<![\w$.]|(?<![\w$.])typeof\s+)fetch(?![\w$:]|\s+as\s+undiciFetch(?![\w$]))|(?<![\w$.])(?:globalThis|global|self|window)\s*\??\.\s*fetch(?![\w$])/g;
const NEW_AGENT = /(?<![\w$.])new\s+(?:[\w$]+\s*\.\s*)?Agent\s*\(/g;
const TAKES_VAULT_CONNECTOR = /(?<![\w$.])vaultConnector\(/;
const UNDICI_IMPORT = /(?<![\w$.])import\s*\{([^{}]*)\}\s*from\s*["']undici["']/g;
const UNDICI_REQUEST_IMPORT = /^\s*(fetch|request|WebSocket)(?:\s+as\s+([\w$]+))?\s*$/;
/** The package's name anywhere but behind `import {…} from` or `import type {…} from` without a `default`, and a path into it everywhere. */
const UNDICI_OTHERWISE_IMPORTED =
  /(?<!(?<![\w$.])import\s*(?:type\s*)?\{(?![^{}]*(?<![\w$])default(?![\w$]))[^{}]*\}\s*from\s*)["'`]undici["'`]|["'`]undici\/[^"'`]*["'`]/g;
/** A static import of names in a stripped source, where every string is empty. */
const NAMED_IMPORT = /(?<![\w$.])import\s*(?:type\s*)?\{[^{}]*\}\s*from\s*""/g;
const HANDED_A_DISPATCHER = /(?<![\w$.])dispatcher(?![\w$])/;

/** Where a member named `fetch` is declared: a `:` or a body stands right behind its parameters, never behind a call's arguments. */
function declaredFetches(code: string): Set<number> {
  const heads = [...code.matchAll(/(?<![\w$.])fetch\s*\(/g)];
  const closed = enclosed(code, /(?<![\w$.])fetch\s*\(/g);
  return new Set(
    heads
      .filter((_, index) => /^\)(?::| \{)/.test(code.slice(closed[index]?.[1])))
      .map((head) => head.index),
  );
}

/** The lines of a source that take the global `fetch`, called, named or handed on, trimmed, in order. */
function globalFetchReads(source: string): string[] {
  const { code } = stripSource(source.replace(INDEXED_FETCH, ".fetch"));
  const declared = declaredFetches(code);
  return linesAt(
    code,
    [...code.matchAll(GLOBAL_FETCH)]
      .map((match) => match.index)
      .filter((index) => !declared.has(index)),
  );
}

/** For each `new Agent(` of a source, in order, whether its arguments hold a call of `vaultConnector`. */
function agentsOnVaultConnector(source: string): boolean[] {
  const { code } = stripSource(source);
  return enclosed(code, NEW_AGENT).map(([from, to]) =>
    TAKES_VAULT_CONNECTOR.test(code.slice(from, to)),
  );
}

/**
 * For each call of undici's `fetch`, `request` or `WebSocket` in a source, in order, whether its
 * arguments name a `dispatcher`; one without goes through undici's global dispatcher and takes the
 * environment's proxy. The names are those the source imports from undici, `undici.…`, and
 * `undiciFetch` and `WebSocket` in every source, since node has a global `WebSocket` of its own.
 * Behind them a `false` for each use whose arguments cannot be read here: undici's `fetch` or
 * `request` that is no plain call, a `new WebSocket` without parentheses, and an import of undici
 * that is no static one of names. A `WebSocket` handed on as a value is not told from its type.
 */
function undiciCallsWithDispatcher(source: string): boolean[] {
  const { code, uncommented } = stripSource(source);
  const functions = ["undiciFetch"];
  const sockets = ["WebSocket"];
  for (const [, names] of uncommented.matchAll(UNDICI_IMPORT)) {
    for (const name of (names as string).split(",")) {
      const [, exported, local = exported] = UNDICI_REQUEST_IMPORT.exec(name) ?? [];
      if (local !== undefined) (exported === "WebSocket" ? sockets : functions).push(local);
    }
  }
  const oneOf = (names: string[]): string =>
    `(?:${names.map((name) => name.replaceAll("$", "\\$")).join("|")})(?![\\w$])`;
  const call = new RegExp(
    `(?<![\\w$.])(?:undici\\s*\\.\\s*(?:fetch|request|WebSocket)|${oneOf([...functions, ...sockets])})\\s*\\(`,
    "g",
  );
  const uncalled = new RegExp(
    `(?<![\\w$.])(?:${oneOf(functions)}|new\\s+${oneOf(sockets)})(?!\\s*\\()`,
    "g",
  );
  const calls = enclosed(code, call).map(([from, to]) =>
    HANDED_A_DISPATCHER.test(code.slice(from, to)),
  );
  const unread = [
    ...code.replace(NAMED_IMPORT, "").matchAll(uncalled),
    ...uncommented.matchAll(UNDICI_OTHERWISE_IMPORTED),
  ];
  return [...calls, ...unread.map(() => false)];
}

describe("the vault's own outbound HTTP clients", () => {
  it("no product source outside `web-ui` calls the global `fetch(` or names `globalThis.fetch`, and every `new Agent(` takes `vaultConnector(`", () => {
    const sources = productSources(PACKAGES).map((path): [string, string] => [
      path,
      readFileSync(resolve(monorepoRoot, path), "utf8"),
    ]);
    const fetches = sources.flatMap(([path, source]) =>
      globalFetchReads(source).map((line) => `${path}: ${line}`),
    );
    expect(fetches).toEqual([]);

    const agents = sources.flatMap(([path, source]) =>
      agentsOnVaultConnector(source).map((taken): [string, boolean] => [path, taken]),
    );
    expect(agents).toEqual([
      ["packages/core/src/injection/http-injector.ts", true],
      ["packages/core/src/injection/mcp-injector.ts", true],
      ["packages/core/src/injection/pinned-post.ts", true],
      ["packages/core/src/injection/vault-fetch.ts", true],
      ["packages/core/src/injection/websocket-injector.ts", true],
      ["packages/egress-proxy/src/upstream.ts", true],
    ]);
  });

  it("every call of undici's `fetch`, `request` and `new WebSocket(` in a product source outside `web-ui` holds a `dispatcher`", () => {
    const calls = productSources(PACKAGES).flatMap((path) =>
      undiciCallsWithDispatcher(readFileSync(resolve(monorepoRoot, path), "utf8")).map(
        (handed): [string, boolean] => [path, handed],
      ),
    );
    expect(calls).toEqual([
      ["packages/core/src/injection/http-injector.ts", true],
      ["packages/core/src/injection/mcp-injector.ts", true],
      ["packages/core/src/injection/pinned-post.ts", true],
      ["packages/core/src/injection/vault-fetch.ts", true],
      ["packages/core/src/injection/websocket-injector.ts", true],
      ["packages/egress-proxy/src/upstream.ts", true],
    ]);
  });

  it.each([
    ["const answer = await fetch(url, init);"],
    ["fetch(url);"],
    ["const answer = quick ? fetch(url) : undefined;"],
    ["const send = options.fetchImpl ?? fetch;"],
    ["const send = fetch as typeof fetch;"],
    ["const { fetch } = globalThis;"],
    ["const send = globalThis.fetch;"],
    ["const send = globalThis?.fetch.bind(globalThis);"],
    ['const send = globalThis["fetch"];', "const send = globalThis.fetch;"],
  ])(
    "a line planted in a copy of a source that takes the global fetch is listed: %s",
    (line, as = line) => {
      expect(globalFetchReads(plantedSource(line))).toEqual([as]);
    },
  );

  it.each([
    "const messages = await client.fetch(uids, parts);",
    "const answer = await undiciFetch(url, { dispatcher });",
    "class Client { async fetch(uids: number[]): Promise<void> {} }",
    "interface Client { fetch(uids: number[]): Promise<void>; }",
    "const server = serve({ fetch: app.fetch, port });",
    'import { Agent, fetch as undiciFetch } from "undici";',
    "type Send = typeof fetch;",
  ])(
    "a line planted in a copy of a source that takes no global fetch is not listed: %s",
    (line) => {
      expect(globalFetchReads(plantedSource(line))).toEqual([]);
    },
  );

  it.each([
    ["const dispatcher = new Agent({ connect: vaultConnector({ lookup }, tls) });", true],
    ["const dispatcher = new Agent();", false],
    ["const dispatcher = new Agent({ connect: { lookup } });", false],
    ["const dispatcher = new Agent({ connect }); vaultConnector({}, tls);", false],
    ["const dispatcher = new undici.Agent({ connect });", false],
  ])("an Agent planted in a copy of a source: %s takes vaultConnector: %s", (line, taken) => {
    expect(agentsOnVaultConnector(plantedSource(line))).toEqual([taken]);
  });

  it.each([
    ["await undiciFetch(url, { ...init, dispatcher });", [true]],
    ["await undiciFetch(url, init);", [false]],
    ['import { Agent, request } from "undici"; await request(url, { method });', [false]],
    [
      'import { request as ask } from "undici"; await ask(url); await ask(url, { dispatcher });',
      [false, true],
    ],
    ["await undici.request(url);", [false]],
    ["const ws = new WebSocket(url, { headers });", [false]],
    ["const ws = new WebSocket(url, { dispatcher: agent });", [true]],
    ["await this.request(url); await request(url);", []],
    ["const send = options.fetchImpl ?? undiciFetch;", [false]],
    ["await undiciFetch?.(url, { dispatcher });", [false]],
    ['import * as u from "undici"; await u.request(url);', [false]],
    ['import undici from "undici"; await undici["fetch"](url);', [false]],
    ['const { request } = await import("undici");', [false]],
    ['import u, { Agent } from "undici"; await u.fetch(url);', [false]],
    ['import undici, { Agent } from "undici"; await undici["fetch"](url);', [false]],
    ['import { default as u } from "undici"; await u.request(url);', [false]],
    ['import { request } from "undici/index.js"; await request(url);', [false]],
    ['import { request } from "undici"; const send = options.send ?? request;', [false]],
    ['import { request } from "undici"; await request?.(url, { dispatcher });', [false]],
    ["const ws = new WebSocket;", [false]],
    ['import { Agent, fetch as undiciFetch } from "undici";', []],
    ['import type { Agent } from "undici";', []],
    ["function wait(ws: WebSocket) { return ws.readyState === WebSocket.OPEN; }", []],
  ])("an undici call planted in a copy of a source: %s holds a dispatcher: %s", (line, handed) => {
    expect(undiciCallsWithDispatcher(plantedSource(line))).toEqual(handed);
  });
});

/** The exports of a module that open a connection, or make what does. */
const DIALLING: Readonly<Record<string, readonly string[]>> = {
  net: ["connect", "createConnection", "Socket"],
  tls: ["connect", "TLSSocket"],
  http: ["request", "get", "Agent", "ClientRequest"],
  https: ["request", "get", "Agent"],
  http2: ["connect"],
};
/** What is left out of undici's names: those whose sites the rows above hold, `Agent` under its own name alone, since they know no other; two that open nothing; and a type. */
const UNDICI_NOT_LISTED =
  /^(?:Agent|(?:fetch|request|WebSocket|FormData|Request)(?:\s+as\s+[\w$]+)?|type\s.+)$/s;
/** A static import or re-export, a dynamic import or a `require` of a module that dials: its clause, its `node:` and its name. */
const DIALLING_IMPORT =
  /(?:(?<![\w$.])(?:import|export)\s*(?<clause>[^"'`;()]*?)\s*from\s*|(?<![\w$.])import\s*\(?\s*|(?<![\w$])(?:require|getBuiltinModule)\s*\(\s*)(?<quote>["'`])(?:node:)?(?<module>net|tls|https?|http2|undici|pg|mysql2(?:\/promise)?|redis|@redis\/client|mongodb)\k<quote>/g;

/**
 * What a source imports that can dial, sorted: a name of `DIALLING`, of undici every name but
 * `UNDICI_NOT_LISTED`, `*` where the import is none of names, and a database driver by itself. An
 * import of types alone is left out, and one of undici that is none of names, which a row above
 * refuses.
 */
function dialImports(source: string): string[] {
  const { uncommented } = stripSource(source);
  const found = [...uncommented.matchAll(DIALLING_IMPORT)].flatMap(({ groups }) => {
    const { clause = "", module } = groups as { clause?: string; module: string };
    if (/^type(?![\w$])/.test(clause)) return [];
    const undici = module === "undici";
    const dialling = DIALLING[module];
    if (dialling === undefined && !undici) return [module];
    const names = /^\{([^{}]*)\}$/.exec(clause)?.[1];
    if (names === undefined) return undici ? [] : [`${module} *`];
    return names
      .split(",")
      .map((name) => name.trim())
      .filter((name) => name !== "" && !(undici && UNDICI_NOT_LISTED.test(name)))
      .map((name) => name.split(/\s+as\s+/, 1)[0] as string)
      .filter((name) => undici || dialling?.includes(name))
      .map((name) => `${module} ${name}`);
  });
  return [...new Set(found)].sort();
}

/**
 * The product sources outside `web-ui` that dial past undici's `Agent`, and what holds
 * `pq_key_exchange` at each: the suite that runs `pqPeerRows` for it, or why the field does not
 * reach it.
 */
const DIALS: ReadonlyArray<
  { path: string; imports: string[] } & ({ rows: string } | { outside: string })
> = [
  {
    path: "packages/cli/src/utils/agent-probe.ts",
    imports: ["net connect"],
    outside: "the daemon's own agent socket on this host: no target and no secret",
  },
  {
    path: "packages/core/src/injection/db-adapters.ts",
    imports: ["mysql2/promise", "net Socket", "net createConnection", "pg"],
    rows: "packages/core/src/injection/database-injector.pq.test.ts",
  },
  {
    path: "packages/core/src/injection/mail/imap-client.ts",
    imports: ["tls connect"],
    rows: "packages/core/src/injection/mail/mail-clients.pq.test.ts",
  },
  {
    path: "packages/core/src/injection/mail/smtp-client.ts",
    imports: ["net connect", "tls connect"],
    rows: "packages/core/src/injection/mail/mail-clients.pq.test.ts",
  },
  {
    path: "packages/core/src/injection/mongo-adapter.ts",
    imports: ["mongodb"],
    rows: "packages/core/src/injection/database-injector.pq.test.ts",
  },
  {
    path: "packages/core/src/injection/pq-tls.ts",
    imports: ["undici buildConnector"],
    rows: "packages/core/src/injection/pq-tls.test.ts",
  },
  {
    path: "packages/core/src/injection/redis-adapter.ts",
    imports: ["redis"],
    rows: "packages/core/src/injection/database-injector.pq.test.ts",
  },
  {
    path: "packages/core/src/injection/ssh-agent/unix-socket.ts",
    imports: ["net connect"],
    outside: "a Unix socket of this host, asked whether it is live: no target and no secret",
  },
  {
    path: "packages/egress-proxy/src/connect.ts",
    imports: ["tls TLSSocket"],
    outside: "the server's side of an intercepted tunnel: the consumer dials, not the vault",
  },
  {
    path: "packages/egress-proxy/src/pass-tunnel.ts",
    imports: ["net createConnection"],
    outside: "a blind tunnel, which the vault does not read (docs/reference/egress-proxy-pass.md)",
  },
  {
    path: "packages/sdk/src/rest-client.ts",
    imports: ["http Agent", "http request", "https Agent", "https request"],
    rows: "packages/sdk/src/rest-client.pq.test.ts",
  },
];

describe("every dial of a product source past undici's Agent stands in a closed list", () => {
  it("each source that imports a connect of node:net or node:tls, a request of node:http or node:https, a name of undici whose sites no row above holds or a database driver, with the suite of its three peers or what puts it outside", () => {
    const dials = productSources(PACKAGES)
      .map((path) => ({
        path,
        imports: dialImports(readFileSync(resolve(monorepoRoot, path), "utf8")),
      }))
      .filter(({ imports }) => imports.length > 0)
      .sort((a, b) => (a.path < b.path ? -1 : 1));
    expect(dials).toEqual(DIALS.map(({ path, imports }) => ({ path, imports })));

    const suites = [...new Set(DIALS.flatMap((dial) => ("rows" in dial ? [dial.rows] : [])))];
    const withoutRows = suites.filter(
      (suite) =>
        !/(?<![\w$.])pqPeerRows\(/.test(
          stripSource(readFileSync(resolve(monorepoRoot, suite), "utf8")).code,
        ),
    );
    expect(suites.length).toBeGreaterThan(0);
    expect(withoutRows).toEqual([]);
  });

  it.each([
    ['import { connect } from "node:tls";', ["tls connect"]],
    ['import { isIP, createConnection as dial } from "node:net";', ["net createConnection"]],
    ['import { get, request } from "node:https";', ["https get", "https request"]],
    ['import { type Socket, connect } from "net";', ["net connect"]],
    ['import {\n  Agent,\n  createServer,\n} from "node:http";', ["http Agent"]],
    ['import tls from "node:tls";', ["tls *"]],
    ['import * as https from "node:https";', ["https *"]],
    ['import net, { isIP } from "node:net";', ["net *"]],
    ['const { request } = await import("node:https");', ["https *"]],
    ['const tls = require("node:tls");', ["tls *"]],
    ['const net = process.getBuiltinModule("node:net");', ["net *"]],
    ['export { connect } from "node:tls";', ["tls connect"]],
    ['export * from "node:http2";', ["http2 *"]],
    ['const { default: pg } = await import("pg");', ["pg"]],
    ['import { createClient } from "@redis/client";', ["@redis/client"]],
    ['import { createPool } from "mysql2";', ["mysql2"]],
    ['import { buildConnector } from "undici";', ["undici buildConnector"]],
    ['import { Pool } from "undici";', ["undici Pool"]],
    ['import { Agent, Client as Direct, request } from "undici";', ["undici Client"]],
    [
      'import {\n  EnvHttpProxyAgent,\n  ProxyAgent,\n  type Dispatcher,\n} from "undici";',
      ["undici EnvHttpProxyAgent", "undici ProxyAgent"],
    ],
    [
      'import { connect, setGlobalDispatcher } from "undici";',
      ["undici connect", "undici setGlobalDispatcher"],
    ],
    ['import { EventSource, stream } from "undici";', ["undici EventSource", "undici stream"]],
    ['import { Agent as Dialler } from "undici";', ["undici Agent"]],
    ['export { RetryAgent } from "undici";', ["undici RetryAgent"]],
  ])("an import planted in a copy of a source is listed: %s", (line, listed) => {
    expect(dialImports(plantedSource(line))).toEqual(listed);
  });

  it.each([
    'import { createServer, STATUS_CODES } from "node:http";',
    'import { isIP } from "node:net";',
    'import type { Socket } from "node:net";',
    'import type { MongoClient } from "mongodb";',
    'import { type Socket, isIP } from "node:net";',
    'import { createSecureContext } from "node:tls";',
    'import { Agent, request } from "undici";',
    'import { Agent, FormData, Request as Asked, fetch as undiciFetch } from "undici";',
    'import { type Pool, WebSocket as Socket } from "undici";',
    'import type { Client } from "undici";',
    '// import { connect } from "node:tls";',
    'const context = { type: "http", engine: "redis" };',
  ])("a line planted in a copy of a source that imports no dial is not listed: %s", (line) => {
    expect(dialImports(plantedSource(line))).toEqual([]);
  });
});

const ERROR_TEXT_PACKAGES = [
  "shared",
  "core",
  "sdk",
  "rest-api",
  "mcp-server",
  "cli",
  "egress-proxy",
  "oauth-proxy",
  "cert-manager",
];
const ERROR_BINDINGS = ["err", "error", "e", "cause", "failure", "reason"];
const CATCH_BINDING =
  /(?<![\w$.])catch\s*\(\s*([\w$]+)|\.catch\(\s*(?:async\s*)?(?:function\s*[\w$]*\s*)?(?:\(\s*([\w$]+)|([\w$]+)\s*=>)/g;
const INDEXED_TEXT_READ = /\[\s*(["'`])(message|stack)\1\s*\]/g;
const INDEXED_CODE_READ = /(?<=[\w$)\]]!?)(?:(\?)\.)?\[\s*(["'`])code\2\s*\]/g;
const CODE_READ = /\.code(?![\w$])/g;
const OPERAND_END = "(?<=(?:[\\w$)\\]\"'`]|\\+\\+|--)\\s*)";
const CODE_JOINED_AFTER_OPERAND = new RegExp(
  `${OPERAND_END}\\+=?\\s*\\(?\\s*[\\w$.?]+(?:\\s+as\\s+[^()]+\\))?\\??\\.code(?![\\w$])|\\.code(?![\\w$])\\s*\\)?\\s*\\+(?![+=])`,
  "g",
);
const BINARY_PLUS = new RegExp(`${OPERAND_END}\\+(?!\\+)=?`, "g");

function enclosed(code: string, opener: RegExp): Array<[number, number]> {
  return [...code.matchAll(opener)].map((match): [number, number] => {
    const from = match.index + match[0].length;
    const [open, close] = match[0].endsWith("{") ? ["{", "}"] : ["(", ")"];
    let depth = 1;
    let to = from;
    for (; to < code.length && depth > 0; to++) {
      if (code.charAt(to) === open) depth++;
      else if (code.charAt(to) === close) depth--;
    }
    return [from, to - 1];
  });
}

function rightOperandCodes(code: string): number[] {
  return [...code.matchAll(BINARY_PLUS)].flatMap((match) => {
    let from = match.index + match[0].length;
    while (/\s/.test(code.charAt(from))) from++;
    const keyword = /(?:await|new)\s+/y;
    keyword.lastIndex = from;
    from += keyword.exec(code)?.[0].length ?? 0;
    let to = from;
    for (;;) {
      const c = code.charAt(to);
      const chained = /\s+\??\./y;
      chained.lastIndex = to;
      const typeArguments = /<[\w$\s.,|&[\]<>"]*>\s*(?=\()/y;
      typeArguments.lastIndex = to;
      if (chained.test(code)) {
        to = chained.lastIndex;
      } else if (typeArguments.test(code)) {
        to = typeArguments.lastIndex;
      } else if (/[\w$.!]/.test(c) || (c === "?" && code.charAt(to + 1) === ".")) {
        to++;
      } else if (c === "(" || c === "[") {
        const close = c === "(" ? ")" : "]";
        let depth = 1;
        for (to++; to < code.length && depth > 0; to++) {
          if (code.charAt(to) === c) depth++;
          else if (code.charAt(to) === close) depth--;
        }
      } else {
        break;
      }
    }
    const read = /\.code!*$/.exec(code.slice(from, to));
    return read === null ? [] : [from + read.index];
  });
}

function linesAt(code: string, offsets: number[]): string[] {
  const lines = new Set(offsets.map((offset) => code.slice(0, offset).split("\n").length - 1));
  return code.split("\n").flatMap((line, index) => (lines.has(index) ? [line.trim()] : []));
}

function errorTextPatterns(code: string): {
  read: RegExp;
  stringified: RegExp;
  joined: RegExp;
} {
  const caught = [...code.matchAll(CATCH_BINDING)].flatMap((match) =>
    match.slice(1).filter((name) => name !== undefined),
  );
  const names = [...new Set([...ERROR_BINDINGS, ...caught])].map((name) =>
    name.replaceAll("$", "\\$"),
  );
  const binding = `(?:${names.join("|")})(?:\\??\\.cause)?`;
  const parenthesised = `\\(\\s*${binding}(?:\\s+as\\s+[^()]+?)?\\s*\\)`;
  return {
    read: new RegExp(
      `\\.(?:message|stack)(?![\\w$])|(?<![\\w$.])String\\(\\s*${binding}(?:\\s+as\\s+[^()]+?)?\\s*\\)`,
      "g",
    ),
    stringified: new RegExp(
      `(?<![\\w$.]|[\\w$)\\]]\\s*[([]\\s*|,\\s*|[!=]==?\\s*|\\btypeof\\s+)${binding}(?![\\w$]|\\s*(?:\\??\\.|[[(]|[!=]==?|instanceof\\b))`,
      "g",
    ),
    joined: new RegExp(
      `${OPERAND_END}\\+=?\\s*${binding}(?![\\w$]|\\s*(?:\\??\\.|[[(]))|(?<![\\w$.])${binding}\\s*\\+(?![+=])` +
        `|${OPERAND_END}\\+=?\\s*${parenthesised}(?!\\s*(?:\\??\\.|[[(]))` +
        `|(?<=(?:^|[\\n,;([{=+\\-*/%&|^!?:<>~]|(?<![\\w$.])(?:return|throw|yield|case|typeof|void|await|else|do|in|of))\\s*)${parenthesised}\\s*\\+(?![+=])`,
      "g",
    ),
  };
}

/**
 * The lines of a stripped source that read a caught error's text, trimmed, in order: a `.message`
 * or `.stack`, or a binding — `ERROR_BINDINGS` and every `catch`'s — or its `.cause` in
 * `String(…)`, cast too, joined by a `+` (after a postfix `++` or `--` too), in parentheses and
 * cast there too (after a keyword too), or where a template's `${…}` may stringify it — a binding
 * as a member's object, a call's argument, an index or a comparison's operand puts no text there.
 * It also lists lines that read no text, failing closed until they are judged; among the classes
 * it over-lists: a unary `+` after a keyword or a `)` (`return +err`); a binding under a prefix
 * operator on the left of a `+` (`!err + "x"`); a call's argument in parentheses beside a `+` where
 * its callee carries type arguments, a `!` or a line break before the `(` (`describe<T>(err) + "x"`);
 * a binding in parentheses, cast or not, as a member's object inside a `${…}` (`${(err as E).name}`);
 * and, through `INDEXED_TEXT_READ`, a lone `["message"]` or `["stack"]` as an array literal
 * (`pick(obj, ["message"])`).
 */
function errorTextReads(code: string): string[] {
  const { read, stringified, joined } = errorTextPatterns(code);
  const offsets = [...code.matchAll(read), ...code.matchAll(joined)].map((match) => match.index);
  for (const [from, to] of enclosed(code, /\$\{/g)) {
    for (const match of code.slice(from, to).matchAll(stringified))
      offsets.push(from + match.index);
  }
  return linesAt(code, offsets);
}

function errorTextReadsOf(source: string): string[] {
  return errorTextReads(stripSource(source.replace(INDEXED_TEXT_READ, ".$2")).code);
}

/**
 * The lines of a stripped source that put a `.code` into a text: inside a template's `${…}` or
 * `String(…)`, or beside a `+` (after a postfix `++` or `--` too), on its right also ending a chain
 * of calls, type arguments, indexes and parentheses, line breaks included, a `!` after it too. The
 * type arguments it steps over are names and members, `keyof`, unions, intersections, arrays,
 * tuples, indexed access, nested generics and string-literal types; an object, function,
 * conditional or template-literal type, or a labelled tuple, ends the chain before the `.code`.
 */
function codesInText(code: string): string[] {
  const inside = [...enclosed(code, /\$\{/g), ...enclosed(code, /(?<![\w$.])String\(/g)];
  const offsets = [...code.matchAll(CODE_READ)]
    .map((match) => match.index)
    .filter((at) => inside.some(([from, to]) => at >= from && at < to));
  for (const match of code.matchAll(CODE_JOINED_AFTER_OPERAND))
    offsets.push(match.index + match[0].lastIndexOf(".code"));
  offsets.push(...rightOperandCodes(code));
  return linesAt(code, offsets);
}

function codesInTextOf(source: string): string[] {
  return codesInText(stripSource(source.replace(INDEXED_CODE_READ, "$1.code")).code);
}

const ERROR_TEXT_READS: Record<string, readonly string[]> = {
  "packages/cli/src/commands/oauth/connect.ts": [
    "printJson({ handle: result.handle, status: result.status, message: result.message });",
  ],
  "packages/cli/src/commands/proxy/ca.ts": [
    'const reason = err instanceof VaultError ? err.message : "";',
    "throw VaultError.invalidInput(`${JSON.stringify(entry)}${reason}`);",
  ],
  "packages/cli/src/commands/secret/use.ts": ["message: options.message,"],
  "packages/cli/src/commands/server.ts": ["console.error(read.message.trimEnd());"],
  "packages/cli/src/commands/ssh-agent/status.ts": [
    "`${listingFailure((err as NodeJS.ErrnoException).code)}${runtimeDir}`,",
  ],
  "packages/cli/src/utils/agent-probe.ts": [
    "return this.message.length - this.offset;",
    "return this.message.readUInt8(this.offset++);",
    "const value = this.message.readUInt32BE(this.offset);",
    "const value = this.message.subarray(this.offset, this.offset + length);",
  ],
  "packages/cli/src/utils/output.ts": [
    "console.error(jsonTextForTerminal(JSON.stringify({ error: err.code, message: err.message })));",
    "return err.message;",
    "return err.message;",
    "return `${err.code}${err.message}`;",
  ],
  "packages/cli/src/utils/proxy-ca.ts": [
    'const expiredAt = EXPIRED_AT.exec(err.message)?.[1] ?? "";',
  ],
  "packages/cli/src/utils/rest-mode.ts": [
    'throw VaultError.invalidInput(read.message.replace("", "").trimEnd());',
  ],
  "packages/cli/src/utils/vault-loader.ts": ["console.error(`${error.message}`);", "`${reason}`,"],
  "packages/core/src/injection/database-injector.ts": [
    'return err instanceof Error ? err.message : "";',
  ],
  "packages/core/src/injection/error-pass.ts": [
    "const message = renderVaultText(record.message, call);",
  ],
  "packages/core/src/injection/http-injector.ts": [
    "const message = err.message.toLowerCase();",
    'const causeMessage = cause?.message?.toLowerCase() ?? "";',
  ],
  "packages/core/src/injection/mail/smtp-client.ts": ["channel.write(dotStuff(opts.message));"],
  "packages/core/src/injection/mcp-injector.ts": ["return outside(err.message, [valueStr]);"],
  "packages/core/src/injection/mcp-stdio-transport.ts": [
    "this.onerror?.(err instanceof Error ? err : new Error(String(err)));",
  ],
  "packages/core/src/injection/output-sanitizer.ts": [
    "const message = redactValuesTracked(err.message, values);",
  ],
  "packages/core/src/injection/smtp-injector.ts": ["message: assembled.message,"],
  "packages/core/src/injection/ssh-agent/index.ts": [
    "vaultText`${errnoToken((err as NodeJS.ErrnoException | null | undefined)?.code)}`,",
  ],
  "packages/core/src/injection/websocket-injector.ts": [
    "sent: action.message !== undefined ? 1 : 0,",
    "if (action.message !== undefined) {",
    "ws.send(action.message);",
  ],
  "packages/core/src/injection/win32-job-wrapper.ts": [
    ': vaultText`${token(err.message, WRAPPER_TEXTS, "")}`;',
  ],
  "packages/core/src/session/session-manager.ts": [
    "err instanceof VaultError ? err.message : undefined,",
    "this.lastLockError = err instanceof Error ? err : new Error(String(err));",
    "this.lastLockError = err instanceof Error ? err : new Error(String(err));",
  ],
  "packages/core/src/vault-engine.ts": [
    "new VaultError(ErrorCode.FILE_IO_ERROR, `${reason}`);",
    "const untold = warnings.filter((warning) => !this.expiredEraseTold.has(warning.message));",
    "this.expiredEraseTold.add(warning.message);",
  ],
  "packages/egress-proxy/src/connect-path.ts": [
    "return refused({ status: 400, error: VaultError.invalidInput(target.message) });",
  ],
  "packages/egress-proxy/src/connect.ts": [
    "const body = JSON.stringify({ error: error.code, message: error.message });",
  ],
  "packages/egress-proxy/src/proxy.ts": [
    "const body = JSON.stringify({ error: refusal.error.code, message: refusal.error.message });",
    ': new VaultError(err.code, redactText(err.message, needles, "").text);',
    'reported: new VaultError(err.code, redactText(err.message, secret, "").text),',
    "return refuse(res, { status: 400, error: VaultError.invalidInput(parsed.message) });",
  ],
  "packages/mcp-server/src/bridge.ts": [
    'throw new VaultError(ErrorCode.FILE_IO_ERROR, read.message.replace("", "").trim());',
  ],
  "packages/mcp-server/src/handler-net.ts": [
    "if (err instanceof VaultError) return `${err.code}${err.message}`;",
  ],
  "packages/mcp-server/src/main.ts": [
    "process.stderr.write(tokenFileOption.message);",
    "process.stderr.write(allowTokenlessOption.message);",
    "process.stderr.write(vaultDirOption.message);",
    "process.stderr.write(urlOption.message);",
    "process.stderr.write(pqKeyExchangeOption.message);",
    "process.stderr.write(parsedPort.message);",
    "process.stderr.write(parsedHosts.message);",
    "process.stderr.write(read.message);",
    "process.stderr.write(`${error.message}`);",
    "`${reason}`,",
    "process.stderr.write(`${err.message}`);",
  ],
  "packages/mcp-server/src/tools/create-secret.ts": [": result.message,"],
  "packages/oauth-proxy/src/start-flow-result.ts": [
    "return { handle: result.handle, status: result.status, message: result.message };",
    "message: device.message,",
  ],
  "packages/rest-api/src/middleware/error-handler.ts": [
    "const body: Record<string, unknown> = { error: err.code, message: err.message };",
  ],
  "packages/sdk/src/import-peer.ts": ["err.message.includes(`${specifier}`)"],
  "packages/sdk/src/rest-client.ts": [
    'if (!isErrorCode(envelope.error) || typeof envelope.message !== "") {',
    "throw new VaultError(envelope.error, envelope.message);",
  ],
  "packages/shared/src/errno-words.ts": ["const message: unknown = err.message;"],
  "packages/shared/src/errors.ts": [
    '`${scheme}${cause === undefined ? "" : `${cause}`}`,',
    "say`${reason}`,",
    "say`${reason}`,",
    "say`${reason}`,",
    "return new VaultError(ErrorCode.ATTACHMENT_REJECTED, say`${reason}`);",
    ": `${reason}${origin}`,",
  ],
  "packages/shared/src/pq-handshake.ts": ["const text: unknown = failure?.message;"],
  "packages/shared/src/schema-issues.ts": [": `${path}${issue.message}`;"],
};

const ERROR_TEXT_NOT_JUDGED_SAFE: Record<
  "noErrorText" | "ownWordsOrUnread",
  Record<string, readonly string[]>
> = {
  noErrorText: {
    "packages/cli/src/commands/oauth/connect.ts": [
      "printJson({ handle: result.handle, status: result.status, message: result.message });",
    ],
    "packages/cli/src/commands/secret/use.ts": ["message: options.message,"],
    "packages/cli/src/commands/server.ts": ["console.error(read.message.trimEnd());"],
    "packages/cli/src/commands/ssh-agent/status.ts": [
      "`${listingFailure((err as NodeJS.ErrnoException).code)}${runtimeDir}`,",
    ],
    "packages/cli/src/utils/agent-probe.ts": [
      "return this.message.length - this.offset;",
      "return this.message.readUInt8(this.offset++);",
      "const value = this.message.readUInt32BE(this.offset);",
      "const value = this.message.subarray(this.offset, this.offset + length);",
    ],
    "packages/cli/src/utils/rest-mode.ts": [
      'throw VaultError.invalidInput(read.message.replace("", "").trimEnd());',
    ],
    "packages/cli/src/utils/vault-loader.ts": ["`${reason}`,"],
    "packages/core/src/injection/mail/smtp-client.ts": ["channel.write(dotStuff(opts.message));"],
    "packages/core/src/injection/smtp-injector.ts": ["message: assembled.message,"],
    "packages/core/src/injection/ssh-agent/index.ts": [
      "vaultText`${errnoToken((err as NodeJS.ErrnoException | null | undefined)?.code)}`,",
    ],
    "packages/core/src/injection/websocket-injector.ts": [
      "sent: action.message !== undefined ? 1 : 0,",
      "if (action.message !== undefined) {",
      "ws.send(action.message);",
    ],
    "packages/core/src/vault-engine.ts": ["new VaultError(ErrorCode.FILE_IO_ERROR, `${reason}`);"],
    "packages/egress-proxy/src/connect-path.ts": [
      "return refused({ status: 400, error: VaultError.invalidInput(target.message) });",
    ],
    "packages/egress-proxy/src/proxy.ts": [
      "return refuse(res, { status: 400, error: VaultError.invalidInput(parsed.message) });",
    ],
    "packages/mcp-server/src/bridge.ts": [
      'throw new VaultError(ErrorCode.FILE_IO_ERROR, read.message.replace("", "").trim());',
    ],
    "packages/mcp-server/src/main.ts": [
      "process.stderr.write(tokenFileOption.message);",
      "process.stderr.write(allowTokenlessOption.message);",
      "process.stderr.write(vaultDirOption.message);",
      "process.stderr.write(urlOption.message);",
      "process.stderr.write(pqKeyExchangeOption.message);",
      "process.stderr.write(parsedPort.message);",
      "process.stderr.write(parsedHosts.message);",
      "process.stderr.write(read.message);",
      "`${reason}`,",
    ],
    "packages/mcp-server/src/tools/create-secret.ts": [": result.message,"],
    "packages/oauth-proxy/src/start-flow-result.ts": [
      "return { handle: result.handle, status: result.status, message: result.message };",
      "message: device.message,",
    ],
    "packages/shared/src/errors.ts": [
      "say`${reason}`,",
      "say`${reason}`,",
      "say`${reason}`,",
      "return new VaultError(ErrorCode.ATTACHMENT_REJECTED, say`${reason}`);",
      ": `${reason}${origin}`,",
    ],
  },
  ownWordsOrUnread: {
    "packages/cli/src/utils/vault-loader.ts": ["console.error(`${error.message}`);"],
    "packages/core/src/injection/mcp-stdio-transport.ts": [
      "this.onerror?.(err instanceof Error ? err : new Error(String(err)));",
    ],
    "packages/core/src/session/session-manager.ts": [
      "this.lastLockError = err instanceof Error ? err : new Error(String(err));",
      "this.lastLockError = err instanceof Error ? err : new Error(String(err));",
    ],
    "packages/mcp-server/src/main.ts": ["process.stderr.write(`${error.message}`);"],
  },
};

/** Every line puts a word of a closed list into a text: an `ErrorCode`, or an errno code through `errnoToken` or a closed switch (`shared.md`). */
const CODES_IN_TEXT: Record<string, readonly string[]> = {
  "packages/cli/src/commands/server.ts": ["console.error(`${consumer}${err.code}`);"],
  "packages/cli/src/commands/ssh-agent/status.ts": [
    "`${listingFailure((err as NodeJS.ErrnoException).code)}${runtimeDir}`,",
  ],
  "packages/cli/src/utils/output.ts": ["return `${err.code}${err.message}`;"],
  "packages/core/src/injection/ssh-agent/index.ts": [
    "vaultText`${errnoToken((err as NodeJS.ErrnoException | null | undefined)?.code)}`,",
  ],
  "packages/mcp-server/src/handler-net.ts": [
    "if (err instanceof VaultError) return `${err.code}${err.message}`;",
  ],
};

describe("the reads of a caught error's text", () => {
  it("a caught error's text is read only at the judged sites", () => {
    expect(ERROR_TEXT_PACKAGES.filter((pkg) => !WORKSPACE.includes(pkg))).toEqual([]);
    const unmapped = Object.values(ERROR_TEXT_NOT_JUDGED_SAFE).flatMap((group) =>
      Object.entries(group).flatMap(([path, lines]) =>
        lines
          .filter((line) => !(ERROR_TEXT_READS[path] ?? []).includes(line))
          .map((line) => `${path}: ${line}`),
      ),
    );
    expect(unmapped).toEqual([]);
    const found = Object.fromEntries(
      productSources(ERROR_TEXT_PACKAGES)
        .map((path): [string, string[]] => [
          path,
          errorTextReadsOf(readFileSync(resolve(monorepoRoot, path), "utf8")),
        ])
        .filter(([, reads]) => reads.length > 0),
    );
    expect(found).toEqual(ERROR_TEXT_READS);
  });

  it("a code is put into a text only at the judged sites, each a word of a closed list", () => {
    const found = Object.fromEntries(
      productSources(ERROR_TEXT_PACKAGES)
        .map((path): [string, string[]] => [
          path,
          codesInTextOf(readFileSync(resolve(monorepoRoot, path), "utf8")),
        ])
        .filter(([, lines]) => lines.length > 0),
    );
    expect(found).toEqual(CODES_IN_TEXT);
  });
});

describe("each check of the error-text pin sees a line planted in a copy of a source", () => {
  const host = readFileSync(resolve(monorepoRoot, PLANT_HOST), "utf8");

  it.each([
    ["console.error(String(err as Error));", "console.error(String(err as Error));"],
    ["console.error(String(err.cause));", "console.error(String(err.cause));"],
    ["console.error(`failed: ${err.cause}`);", "console.error(`${err.cause}`);"],
    ['console.error(err["message"]);', "console.error(err.message);"],
    ['console.error("failed: " + err);', 'console.error("" + err);'],
    [
      "try { run(); } catch (ex) { console.error(`failed: ${ex}`); }",
      "try { run(); } catch (ex) { console.error(`${ex}`); }",
    ],
    [
      "void run().catch((ex) => console.error(String(ex)));",
      "void run().catch((ex) => console.error(String(ex)));",
    ],
    ['console.error("failed: " + (err as Error));', 'console.error("" + (err as Error));'],
    ['console.error((err as Error) + " failed");', 'console.error((err as Error) + "");'],
    ['console.error("failed: " + (err));', 'console.error("" + (err));'],
    [
      'function planted(err: unknown) { return (err) + " failed"; }',
      'function planted(err: unknown) { return (err) + ""; }',
    ],
    [
      'function planted(err: unknown) { throw (err as Error) + " failed"; }',
      'function planted(err: unknown) { throw (err as Error) + ""; }',
    ],
    ["console.error(count++ + err);", "console.error(count++ + err);"],
  ])("errorTextReads lists %s", (line, expected) => {
    expect(errorTextReadsOf(plantedSource(line))).toEqual([...errorTextReadsOf(host), expected]);
  });

  it.each([
    'console.error("failed: " + (err as VaultError).name);',
    'console.error(describe(err) + " failed");',
  ])("errorTextReads does not list %s", (line) => {
    expect(errorTextReadsOf(plantedSource(line))).toEqual(errorTextReadsOf(host));
  });

  it.each([
    ["console.error(`failed: ${err.code}`);", "console.error(`${err.code}`);"],
    ["console.error(String(err.code));", "console.error(String(err.code));"],
    ['console.error("failed: " + err.code);', 'console.error("" + err.code);'],
    ['console.error("failed: " + errs[0].code);', 'console.error("" + errs[0].code);'],
    ['console.error("failed: " + codeOf(err).code);', 'console.error("" + codeOf(err).code);'],
    [
      'console.error("failed: " + (await pending).code);',
      'console.error("" + (await pending).code);',
    ],
    [
      'console.error("failed: " + (err as VaultError).cause.code);',
      'console.error("" + (err as VaultError).cause.code);',
    ],
    [
      'console.error("failed: " + codeOf(first(err)).code);',
      'console.error("" + codeOf(first(err)).code);',
    ],
    ['console.error("failed: " +\n  codeOf(err)\n    .cause\n    .code);', ".code);"],
    ["console.error(count++ + err.code);", "console.error(count++ + err.code);"],
    ["console.error(count++ + (err.code));", "console.error(count++ + (err.code));"],
    ['console.error(err.code + " failed");', 'console.error(err.code + "");'],
    ['console.error((err.code) + " failed");', 'console.error((err.code) + "");'],
    ['console.error("x" + codeOf<E>(err).code);', 'console.error("" + codeOf<E>(err).code);'],
    ['console.error("x" + (err as E)["code"]);', 'console.error("" + (err as E).code);'],
    ['console.error("x" + codeOf(err).code!);', 'console.error("" + codeOf(err).code!);'],
  ])("codesInText lists %s", (line, expected) => {
    expect(codesInTextOf(plantedSource(line))).toEqual([...codesInTextOf(host), expected]);
  });

  it.each(['console.error(pick(obj, ["code"]) + "");'])("codesInText does not list %s", (line) => {
    expect(codesInTextOf(plantedSource(line))).toEqual(codesInTextOf(host));
  });
});
