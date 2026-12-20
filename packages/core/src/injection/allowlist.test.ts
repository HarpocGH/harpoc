import { basename, dirname, join } from "node:path";
import { mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import {
  allowlistNamesAuthority,
  controlledPathDirs,
  matchesHostAllowlist,
  matchesHostPortAllowlist,
  matchesPlainUpstream,
  matchesUrlAllowlist,
  resolveAndMatchCommand,
  resolveAndMatchCommandPaths,
  resolveExecutable,
  resolveExecutablePaths,
} from "./allowlist.js";
import type { HostPortTarget } from "../index.js";

// ---------------------------------------------------------------------------
// Host / host:port allowlist
// ---------------------------------------------------------------------------

describe("matchesHostAllowlist", () => {
  it("denies by default when the allowlist is empty", () => {
    expect(matchesHostAllowlist("evil.example.com", [])).toBe(false);
  });

  it("matches an exact host (case-insensitive)", () => {
    expect(matchesHostAllowlist("Deploy.Example.com", ["deploy.example.com"])).toBe(true);
    expect(matchesHostAllowlist("other.example.com", ["deploy.example.com"])).toBe(false);
  });

  it("matches a subdomain wildcard but not the bare domain", () => {
    expect(matchesHostAllowlist("a.example.com", ["*.example.com"])).toBe(true);
    expect(matchesHostAllowlist("example.com", ["*.example.com"])).toBe(false);
  });

  it("folds ASCII letters only: a target host carrying a non-ASCII letter matches no pattern", () => {
    expect(matchesHostAllowlist("\u212Araken.example", ["kraken.example"])).toBe(false);
  });

  it("folds ASCII letters only: a non-ASCII pattern does not fold onto an ASCII host", () => {
    expect(matchesHostAllowlist("kraken.example", ["\u212Araken.example"])).toBe(false);
  });
});

describe("matchesHostPortAllowlist", () => {
  it("denies by default when the allowlist is empty", () => {
    expect(
      matchesHostPortAllowlist({ host: "db.example.com", port: 5432, defaultPort: 5432 }, []),
    ).toBe(false);
  });

  it("matches host:port exactly", () => {
    const target = { host: "db.example.com", port: 5432, defaultPort: 5432 };
    expect(matchesHostPortAllowlist(target, ["db.example.com:5432"])).toBe(true);
    expect(matchesHostPortAllowlist({ ...target, port: 5433 }, ["db.example.com:5432"])).toBe(
      false,
    );
  });

  it("a host:port pattern admits its own port whatever the target's default", () => {
    const target = { host: "db.example.com", port: 5433, defaultPort: 5432 };
    expect(matchesHostPortAllowlist(target, ["db.example.com:5433"])).toBe(true);
    expect(matchesHostPortAllowlist({ ...target, port: 5432 }, ["db.example.com:5433"])).toBe(
      false,
    );
  });

  it("a pattern that omits the port admits the target's default port alone", () => {
    const host = "db.example.com";
    expect(matchesHostPortAllowlist({ host, port: 5432, defaultPort: 5432 }, [host])).toBe(true);
    expect(matchesHostPortAllowlist({ host, port: 3306, defaultPort: 3306 }, [host])).toBe(true);
    expect(matchesHostPortAllowlist({ host, port: 3306, defaultPort: 5432 }, [host])).toBe(false);
    expect(matchesHostPortAllowlist({ host, port: 5432, defaultPort: 3306 }, [host])).toBe(false);
  });

  it.each([
    ["a bare address", "10.1.2.3", "10.1.2.3"],
    ["a *. pattern", "*.db.example.com", "primary.db.example.com"],
  ])("%s admits the target's default port alone", (_label, pattern, host) => {
    expect(matchesHostPortAllowlist({ host, port: 993, defaultPort: 993 }, [pattern])).toBe(true);
    expect(matchesHostPortAllowlist({ host, port: 143, defaultPort: 993 }, [pattern])).toBe(false);
    expect(matchesHostPortAllowlist({ host, port: 1, defaultPort: 993 }, [pattern])).toBe(false);
    expect(matchesHostPortAllowlist({ host, port: 65_535, defaultPort: 993 }, [pattern])).toBe(
      false,
    );
  });

  it("a pattern that omits the port admits nothing where the target has no default port", () => {
    const host = "db.example.com";
    const unset = { host, port: undefined, defaultPort: undefined };
    expect(matchesHostPortAllowlist(unset as unknown as HostPortTarget, [host])).toBe(false);
    expect(
      matchesHostPortAllowlist({ host, port: Number.NaN, defaultPort: Number.NaN }, [host]),
    ).toBe(false);
  });

  it("supports a subdomain wildcard with a port", () => {
    expect(
      matchesHostPortAllowlist({ host: "primary.db.example.com", port: 5432, defaultPort: 5432 }, [
        "*.db.example.com:5432",
      ]),
    ).toBe(true);
    expect(
      matchesHostPortAllowlist({ host: "evil.example.com", port: 5432, defaultPort: 5432 }, [
        "*.db.example.com:5432",
      ]),
    ).toBe(false);
  });

  it("a target host carrying a non-ASCII letter matches no pattern, not even its own spelling", () => {
    expect(
      matchesHostPortAllowlist({ host: "b\u00fccher.example", port: 5432, defaultPort: 5432 }, [
        "b\u00fccher.example",
      ]),
    ).toBe(false);
  });

  it("a capital sigma ending the target host does not fold onto a final-sigma pattern", () => {
    expect(
      matchesHostPortAllowlist({ host: "x.a\u03a3", port: 1, defaultPort: 1 }, ["x.a\u03c2"]),
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// URL allowlist
// ---------------------------------------------------------------------------

describe("matchesUrlAllowlist", () => {
  it("denies by default when the allowlist is empty", () => {
    expect(matchesUrlAllowlist("https://anywhere.example/x", [])).toBe(false);
  });

  it("matches a bracketed IPv6 literal host in its WHATWG-canonical form", () => {
    expect(matchesUrlAllowlist("https://[fc00::1]/api", ["https://[fc00::1]/*"])).toBe(true);
    expect(matchesUrlAllowlist("https://[fc00::1]/api", ["https://[FC00:0::1]/*"])).toBe(true);
    expect(matchesUrlAllowlist("http://[::1]:8443/x", ["http://[0:0::1]:8443/*"])).toBe(true);
    expect(
      matchesUrlAllowlist("wss://[::ffff:192.168.1.1]/x", ["wss://[::ffff:192.168.1.1]/*"]),
    ).toBe(true);
  });

  it("a bracketed pattern binds its port and scheme like any other", () => {
    expect(matchesUrlAllowlist("http://[::1]:8443/x", ["http://[::1]/*"])).toBe(false);
    expect(matchesUrlAllowlist("http://[::1]:8443/x", ["https://[::1]:8443/*"])).toBe(false);
    expect(matchesUrlAllowlist("https://[fc00::1]/api", ["https://[fc00::2]/*"])).toBe(false);
  });

  it("matches an exact URL", () => {
    expect(
      matchesUrlAllowlist("https://api.github.com/user", ["https://api.github.com/user"]),
    ).toBe(true);
  });

  it("matches a path wildcard", () => {
    const patterns = ["https://api.github.com/*"];
    expect(matchesUrlAllowlist("https://api.github.com/user/repos", patterns)).toBe(true);
    expect(matchesUrlAllowlist("https://api.github.com/", patterns)).toBe(true);
  });

  it("rejects a different host", () => {
    expect(matchesUrlAllowlist("https://evil.com/steal", ["https://api.github.com/*"])).toBe(false);
  });

  it("rejects a suffix-confusion host", () => {
    // api.github.com.evil.com must not match api.github.com
    expect(
      matchesUrlAllowlist("https://api.github.com.evil.com/x", ["https://api.github.com/*"]),
    ).toBe(false);
  });

  it("rejects a scheme mismatch", () => {
    expect(matchesUrlAllowlist("http://api.github.com/x", ["https://api.github.com/*"])).toBe(
      false,
    );
  });

  it("rejects a port mismatch", () => {
    expect(matchesUrlAllowlist("https://api.github.com:8443/x", ["https://api.github.com/*"])).toBe(
      false,
    );
  });

  it("supports a subdomain wildcard", () => {
    const patterns = ["https://*.github.com/*"];
    expect(matchesUrlAllowlist("https://api.github.com/x", patterns)).toBe(true);
    expect(matchesUrlAllowlist("https://raw.github.com/y", patterns)).toBe(true);
    expect(matchesUrlAllowlist("https://github.com/z", patterns)).toBe(false);
    expect(matchesUrlAllowlist("https://api.github.com.evil.com/x", patterns)).toBe(false);
  });

  it("matches any of several patterns", () => {
    const patterns = ["https://api.github.com/*", "https://api.gitlab.com/*"];
    expect(matchesUrlAllowlist("https://api.gitlab.com/projects", patterns)).toBe(true);
  });

  it("rejects an unparseable URL when the allowlist is non-empty", () => {
    expect(matchesUrlAllowlist("not-a-url", ["https://api.github.com/*"])).toBe(false);
  });

  it("matches a non-ASCII URL host in the form the URL parser maps it to", () => {
    expect(matchesUrlAllowlist("https://\u212Araken.example/x", ["https://kraken.example/*"])).toBe(
      true,
    );
  });
});

describe("allowlistNamesAuthority", () => {
  const target = new URL("https://127.0.0.1:9000/x");

  it("an https entry of the host and port names it, whatever its path", () => {
    expect(allowlistNamesAuthority(target, ["https://127.0.0.1:9000/none/*"])).toBe(true);
  });

  it("a *. host pattern names it as matchesUrlAllowlist matches it", () => {
    expect(allowlistNamesAuthority(target, ["https://*.0.0.1:9000/*"])).toBe(true);
  });

  it("a bracketed IPv6 entry names the host in its canonical form", () => {
    expect(
      allowlistNamesAuthority(new URL("https://[::1]:9000/x"), ["https://[0:0::1]:9000/*"]),
    ).toBe(true);
  });

  it("another port, :443 against none, an http entry and an empty list do not", () => {
    expect(allowlistNamesAuthority(target, ["https://127.0.0.1:9001/*"])).toBe(false);
    expect(
      allowlistNamesAuthority(new URL("https://127.0.0.1/x"), ["https://127.0.0.1:443/*"]),
    ).toBe(false);
    expect(allowlistNamesAuthority(target, ["http://127.0.0.1:9000/*"])).toBe(false);
    expect(allowlistNamesAuthority(target, [])).toBe(false);
  });
});

describe("matchesPlainUpstream", () => {
  const target = new URL("http://127.0.0.1:9000/x");

  it("an http entry spelling the host in full, its port and path matching, matches", () => {
    expect(matchesPlainUpstream(target, ["http://127.0.0.1:9000/*"])).toBe(true);
    expect(matchesPlainUpstream(new URL("http://[::1]:9000/x"), ["http://[0:0::1]:9000/*"])).toBe(
      true,
    );
  });

  it("a port-less entry matches a target on port 80", () => {
    expect(matchesPlainUpstream(new URL("http://127.0.0.1/x"), ["http://127.0.0.1/*"])).toBe(true);
  });

  it("a *. host pattern never matches, though it matches by suffix", () => {
    expect(matchesPlainUpstream(target, ["http://*.0.0.1:9000/*"])).toBe(false);
  });

  it("a path, port or :80 mismatch, an https entry and an https: target do not match", () => {
    expect(matchesPlainUpstream(target, ["http://127.0.0.1:9000/api/*"])).toBe(false);
    expect(matchesPlainUpstream(target, ["http://127.0.0.1:9001/*"])).toBe(false);
    expect(matchesPlainUpstream(new URL("http://127.0.0.1/x"), ["http://127.0.0.1:80/*"])).toBe(
      false,
    );
    expect(matchesPlainUpstream(target, ["https://127.0.0.1:9000/*"])).toBe(false);
    expect(
      matchesPlainUpstream(new URL("https://127.0.0.1:9000/x"), ["http://127.0.0.1:9000/*"]),
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Command allowlist
// ---------------------------------------------------------------------------

const NODE = realpathSync(process.execPath);
const NODE_DIR = dirname(NODE);
const NODE_BASE = basename(NODE);

describe("controlledPathDirs", () => {
  it("returns a non-empty PATH in the test environment", () => {
    expect(controlledPathDirs().length).toBeGreaterThan(0);
  });
});

describe("resolveExecutable", () => {
  it("resolves an absolute path to its realpath", () => {
    expect(resolveExecutable(process.execPath, [])).toBe(NODE);
  });

  it("resolves a bare name against the provided PATH dirs", () => {
    expect(resolveExecutable(NODE_BASE, [NODE_DIR])).toBe(NODE);
  });

  it("returns null for an unknown command", () => {
    expect(resolveExecutable("definitely-not-a-real-binary-xyz", controlledPathDirs())).toBeNull();
  });

  it("returns null for a relative path with a separator", () => {
    expect(resolveExecutable("./node", [NODE_DIR])).toBeNull();
  });
});

describe("resolveExecutablePaths", () => {
  it("answers an absolute path as found and its realpath as resolved", () => {
    expect(resolveExecutablePaths(process.execPath, [])).toEqual({
      found: process.execPath,
      resolved: NODE,
    });
  });

  it("answers a bare name's PATH hit as found", () => {
    expect(resolveExecutablePaths(NODE_BASE, [NODE_DIR])).toEqual({
      found: join(NODE_DIR, NODE_BASE),
      resolved: NODE,
    });
  });

  // Skips on win32: creating a symlink needs Developer Mode or elevation there.
  it.skipIf(process.platform === "win32")(
    "answers the PATH hit as found and the link's target as resolved",
    () => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-found-")));
      try {
        const multi = join(dir, "multi");
        const link = join(dir, "docker");
        writeFileSync(multi, "");
        symlinkSync(multi, link);
        expect(resolveExecutablePaths("docker", [dir])).toEqual({ found: link, resolved: multi });
        expect(resolveExecutablePaths(link, [])).toEqual({ found: link, resolved: multi });
        expect(resolveExecutable("docker", [dir])).toBe(multi);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  it.each([
    ["an absolute path", process.execPath, [] as string[], NODE],
    ["a bare name on the PATH", NODE_BASE, [NODE_DIR], NODE],
    ["a bare name on no PATH", NODE_BASE, [] as string[], null],
    ["an unknown command", "definitely-not-a-real-binary-xyz", controlledPathDirs(), null],
    ["a relative path with a slash", "./node", [NODE_DIR], null],
    ["a relative path with a backslash", ".\\node", [NODE_DIR], null],
  ])("answers null exactly where resolveExecutable does: %s", (_label, command, dirs, expected) => {
    expect(resolveExecutablePaths(command, dirs)?.resolved ?? null).toBe(expected);
    expect(resolveExecutable(command, dirs)).toBe(expected);
  });
});

describe("resolveAndMatchCommand", () => {
  it("returns the resolved path when the command is allowlisted (absolute)", () => {
    expect(resolveAndMatchCommand(process.execPath, [process.execPath], [])).toBe(NODE);
  });

  it("treats a bare name and its absolute path as equivalent", () => {
    // requested by absolute path, allowlisted by bare name — both resolve equal
    expect(resolveAndMatchCommand(process.execPath, [NODE_BASE], [NODE_DIR])).toBe(NODE);
    // requested by bare name, allowlisted by absolute path
    expect(resolveAndMatchCommand(NODE_BASE, [process.execPath], [NODE_DIR])).toBe(NODE);
  });

  it("denies by default when the allowlist is empty", async () => {
    await expectVaultError(
      () => resolveAndMatchCommand(process.execPath, [], []),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });

  it("denies a command not in the allowlist", async () => {
    await expectVaultError(
      () => resolveAndMatchCommand(process.execPath, ["some-other-binary"], controlledPathDirs()),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });

  it("denies an unresolvable command", async () => {
    await expectVaultError(
      () => resolveAndMatchCommand("definitely-not-real-xyz", ["definitely-not-real-xyz"], []),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });
});

describe("resolveAndMatchCommandPaths", () => {
  it("answers the command's two paths and the found path of each entry that resolves to its file, in the allowlist's order", () => {
    const allowlist = [process.execPath, "definitely-not-a-real-binary-xyz", NODE_BASE];
    expect(resolveAndMatchCommandPaths(NODE_BASE, allowlist, [NODE_DIR])).toEqual({
      found: join(NODE_DIR, NODE_BASE),
      resolved: NODE,
      matchedEntries: [process.execPath, join(NODE_DIR, NODE_BASE)],
    });
    expect(resolveAndMatchCommand(NODE_BASE, allowlist, [NODE_DIR])).toBe(NODE);
  });

  // Skips on win32: creating a symlink needs Developer Mode or elevation there.
  it.skipIf(process.platform === "win32")(
    "answers the links two entries name, in the allowlist's order, and no entry that resolves elsewhere",
    () => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-matched-")));
      try {
        const multi = join(dir, "multi");
        const tool = join(dir, "tool");
        const docker = join(dir, "docker");
        const other = join(dir, "other");
        writeFileSync(multi, "");
        writeFileSync(tool, "");
        symlinkSync(multi, docker);
        symlinkSync(multi, other);
        expect(resolveAndMatchCommandPaths(multi, [other, tool, docker], [])).toEqual({
          found: multi,
          resolved: multi,
          matchedEntries: [other, docker],
        });
        expect(resolveAndMatchCommandPaths("other", ["tool", "docker"], [dir])).toEqual({
          found: other,
          resolved: multi,
          matchedEntries: [docker],
        });
        expect(resolveAndMatchCommand("other", ["tool", "docker"], [dir])).toBe(multi);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  it.each([
    ["an empty allowlist", process.execPath, [] as string[], [] as string[]],
    ["a command on no entry", process.execPath, ["some-other-binary"], controlledPathDirs()],
    [
      "an unresolvable command",
      "definitely-not-real-xyz",
      ["definitely-not-real-xyz"],
      [] as string[],
    ],
  ])("refuses as resolveAndMatchCommand does: %s", async (_label, command, allowlist, dirs) => {
    const viaPaths = await expectVaultError(
      () => resolveAndMatchCommandPaths(command, allowlist, dirs),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
    const direct = await expectVaultError(
      () => resolveAndMatchCommand(command, allowlist, dirs),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
    expect(viaPaths.message).toBe(direct.message);
  });
});

// Batch files are excluded by the vault itself, not by relying on patched
// Node's EINVAL for shell-less .cmd/.bat spawns (CVE-2024-27980).
const describeWindows = describe.skipIf(process.platform !== "win32");

describeWindows("Windows batch file exclusion", () => {
  let dir: string;
  let symlinkToBatch: string | null = null;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-batch-"));
    writeFileSync(join(dir, "tool.cmd"), "@echo off\r\n");
    writeFileSync(join(dir, "tool.bat"), "@echo off\r\n");
    writeFileSync(join(dir, "tool.exe"), "");
    writeFileSync(join(dir, "batchonly.cmd"), "@echo off\r\n");
    writeFileSync(join(dir, "batchonly.bat"), "@echo off\r\n");
    writeFileSync(join(dir, "UPPER.CMD"), "@echo off\r\n");
    try {
      // File symlinks need Developer Mode or elevation on Windows.
      symlinkSync(join(dir, "tool.cmd"), join(dir, "looks-safe.exe"), "file");
      symlinkToBatch = join(dir, "looks-safe.exe");
    } catch {
      symlinkToBatch = null;
    }
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("does not probe .cmd/.bat when resolving a bare name", () => {
    expect(resolveExecutable("batchonly", [dir])).toBeNull();
  });

  it("still probes .exe for a bare name, even with batch siblings", () => {
    expect(resolveExecutable("tool", [dir])).toBe(realpathSync(join(dir, "tool.exe")));
  });

  it("rejects an absolute path to a batch file, case-insensitively", () => {
    expect(resolveExecutable(join(dir, "tool.cmd"), [])).toBeNull();
    expect(resolveExecutable(join(dir, "tool.bat"), [])).toBeNull();
    expect(resolveExecutable(join(dir, "UPPER.CMD"), [])).toBeNull();
  });

  it("finds the .exe beside batch siblings and finds no batch file", () => {
    expect(resolveExecutablePaths("tool", [dir])).toEqual({
      found: join(dir, "tool.exe"),
      resolved: realpathSync(join(dir, "tool.exe")),
    });
    expect(resolveExecutablePaths("batchonly", [dir])).toBeNull();
    expect(resolveExecutablePaths(join(dir, "tool.cmd"), [])).toBeNull();
  });

  it("denies a batch file at the command-allowlist choke point even when allowlisted", async () => {
    const cmd = join(dir, "tool.cmd");
    await expectVaultError(
      () => resolveAndMatchCommand(cmd, [cmd], []),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });

  it("rejects a symlink whose resolved target is a batch file", async (ctx) => {
    if (!symlinkToBatch) return ctx.skip();
    const link = symlinkToBatch;
    expect(resolveExecutable(link, [])).toBeNull();
    await expectVaultError(
      () => resolveAndMatchCommand(link, [link], []),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });
});

// On Windows only a PE file is spawnable: CreateProcess refuses everything else
// (ERROR_BAD_EXE_FORMAT), and Docker Desktop 4.87 ships a POSIX shell shim named
// `docker` beside `docker.exe`, which the bare-name probe found first.
describeWindows("Windows executable extensions", () => {
  let dir: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-pe-"));
    writeFileSync(join(dir, "docker"), '#!/usr/bin/env sh\nexec "$0.exe" "$@"\n');
    writeFileSync(join(dir, "docker.exe"), "");
    writeFileSync(join(dir, "shimonly"), "#!/usr/bin/env sh\nexit 0\n");
    writeFileSync(join(dir, "UPPER.EXE"), "");
    writeFileSync(join(dir, "tool2.com"), "");
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("skips an extensionless sibling and resolves the .exe for a bare name", () => {
    expect(resolveExecutable("docker", [dir])).toBe(realpathSync(join(dir, "docker.exe")));
  });

  it("resolves nothing for a bare name whose only candidate is extensionless", () => {
    expect(resolveExecutable("shimonly", [dir])).toBeNull();
  });

  it("refuses an absolute extensionless path at the resolver and at the allowlist choke point", async () => {
    const shim = join(dir, "shimonly");
    expect(resolveExecutable(shim, [])).toBeNull();
    await expectVaultError(
      () => resolveAndMatchCommand(shim, [shim], []),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });

  it("resolves an absolute extensionless path to its .exe sibling, never to the file itself", () => {
    const shim = join(dir, "docker");
    const exe = realpathSync(join(dir, "docker.exe"));
    expect(resolveExecutable(shim, [])).toBe(exe);
    expect(resolveAndMatchCommand(shim, [shim], [])).toBe(exe);
  });

  it("finds the .exe it resolves, never the extensionless sibling the probe skipped", () => {
    const exe = join(dir, "docker.exe");
    expect(resolveExecutablePaths("docker", [dir])).toEqual({
      found: exe,
      resolved: realpathSync(exe),
    });
    expect(resolveExecutablePaths(join(dir, "docker"), [])).toEqual({
      found: exe,
      resolved: realpathSync(exe),
    });
    expect(resolveExecutablePaths("shimonly", [dir])).toBeNull();
    expect(resolveExecutablePaths(join(dir, "shimonly"), [])).toBeNull();
  });

  it("matches an entry whatever its case and answers each matched entry as the probe found it", () => {
    const exe = join(dir, "docker.exe");
    const upper = join(dir, "DOCKER.EXE");
    const allowlist = [upper, "shimonly", join(dir, "docker")];
    expect(resolveAndMatchCommandPaths("docker", allowlist, [dir])).toEqual({
      found: exe,
      resolved: realpathSync(exe),
      matchedEntries: [upper, exe],
    });
    expect(resolveAndMatchCommand("docker", allowlist, [dir])).toBe(realpathSync(exe));
  });

  it("accepts .exe and .com, whatever the extension's case", () => {
    const upper = join(dir, "UPPER.EXE");
    expect(resolveExecutable(upper, [])).toBe(realpathSync(upper));
    expect(resolveExecutable("tool2", [dir])).toBe(realpathSync(join(dir, "tool2.com")));
  });
});
