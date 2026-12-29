import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ErrorCode, sftpActionSchema, sshActionSchema, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import {
  isSshName,
  isSshReadablePath,
  sshHardeningArgs,
  sshTargetRefusal,
  writeIdentityFile,
  writeKnownHosts,
} from "./ssh-common.js";
import { overrideTempEnv, restoreTempEnv } from "./__fixtures__/temp-env.js";

const PIN = "deploy.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIApin";
const ID = "/tmp/harpoc-ssh-id-x/identity.pub";
const UNREADABLE =
  "the temporary directory's path holds a character the ssh client does not read as written";

const BS = String.fromCharCode(92);
const REAL_PLATFORM = process.platform;

function stubPlatform(value: NodeJS.Platform): void {
  Object.defineProperty(process, "platform", { value, configurable: true });
}

/** A path as a quoted known-hosts value holds it: on win32 every `\` written as `/`. */
function quotedPath(path: string): string {
  return process.platform === "win32" ? path.replaceAll(BS, "/") : path;
}

/** The value of the `-o <name>="<value>"` word of `args`, its quotes taken off. */
function optionValue(args: string[], name: string): string | undefined {
  const word = args.find((a) => a.startsWith(`${name}="`));
  return word === undefined ? undefined : word.slice(name.length + 2, -1);
}

afterEach(() => {
  stubPlatform(REAL_PLATFORM);
});

describe("sshHardeningArgs", () => {
  it("trusts the pinned known_hosts alone — the global file is an empty file of the vault's own, never `none`", () => {
    const kh = writeKnownHosts([PIN]);
    try {
      expect(kh.globalFile).toBe(join(dirname(kh.file), "global_known_hosts"));
      expect(readFileSync(kh.globalFile, "utf8")).toBe("");
      const args = sshHardeningArgs(kh, ID, 15, false);
      const at = args.indexOf(`UserKnownHostsFile="${quotedPath(kh.file)}"`);
      expect(at).toBeGreaterThan(0);
      expect(args[at - 1]).toBe("-o");
      expect(args.slice(at + 1, at + 3)).toEqual([
        "-o",
        `GlobalKnownHostsFile="${quotedPath(kh.globalFile)}"`,
      ]);
      expect(args.some((a) => a.startsWith("GlobalKnownHostsFile=none"))).toBe(false);
      expect(args).toContain("StrictHostKeyChecking=yes");
    } finally {
      kh.dispose();
    }
  });

  it("on win32 the two known-hosts values are written with forward slashes", () => {
    stubPlatform("win32");
    const share = `${BS}${BS}srv${BS}share${BS}d`;
    const identity = `C:${BS}Users${BS}a b${BS}T${BS}harpoc-ssh-id-x${BS}identity.pub`;

    const args = sshHardeningArgs(
      { file: `${share}${BS}known_hosts`, globalFile: `${share}${BS}global_known_hosts` },
      identity,
      15,
      false,
    );
    const spaced = sshHardeningArgs(
      {
        file: `C:${BS}Users${BS}a b${BS}T${BS}harpoc-ssh-x${BS}known_hosts`,
        globalFile: `C:${BS}Users${BS}a b${BS}T${BS}harpoc-ssh-x${BS}global_known_hosts`,
      },
      identity,
      15,
      false,
    );

    expect(args.slice(0, 8)).toEqual([
      "-F",
      "none",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      'UserKnownHostsFile="//srv/share/d/known_hosts"',
      "-o",
      'GlobalKnownHostsFile="//srv/share/d/global_known_hosts"',
    ]);
    expect(args[args.indexOf("-i") + 1]).toBe(identity);
    expect(spaced.length).toBe(args.length);
    expect(spaced.slice(4, 8)).toEqual([
      "-o",
      'UserKnownHostsFile="C:/Users/a b/T/harpoc-ssh-x/known_hosts"',
      "-o",
      'GlobalKnownHostsFile="C:/Users/a b/T/harpoc-ssh-x/global_known_hosts"',
    ]);
  });

  it("off win32 the values are written as they are", () => {
    stubPlatform("linux");
    const kh = { file: `/t/a${BS}b c/known_hosts`, globalFile: `/t/a${BS}b c/global_known_hosts` };

    const args = sshHardeningArgs(kh, `/t/a${BS}b c/identity.pub`, 15, false);

    expect(optionValue(args, "UserKnownHostsFile")).toBe(kh.file);
    expect(optionValue(args, "GlobalKnownHostsFile")).toBe(kh.globalFile);
    expect(args[args.indexOf("-i") + 1]).toBe(`/t/a${BS}b c/identity.pub`);
  });
});

describe("isSshReadablePath", () => {
  it.each(['/t/a"b/kh', "/t/a%b/kh", "/t/a$" + "{X}b/kh"])(
    "%s is not readable on any platform",
    (p) => {
      expect(isSshReadablePath(p, "linux")).toBe(false);
      expect(isSshReadablePath(p, "win32")).toBe(false);
    },
  );

  it("a doubled backslash and a backslash before a quote are refused off win32 alone", () => {
    const doubled = `/t/a${BS}${BS}b`;
    const beforeQuote = `/t/a${BS}'b`;
    const single = `/t/a${BS}b`;
    expect([doubled, beforeQuote, single].map((p) => Buffer.from(p).toString("hex"))).toEqual([
      "2f742f615c5c62",
      "2f742f615c2762",
      "2f742f615c62",
    ]);

    expect(isSshReadablePath(doubled, "linux")).toBe(false);
    expect(isSshReadablePath(beforeQuote, "linux")).toBe(false);
    expect(isSshReadablePath(doubled, "win32")).toBe(true);
    expect(isSshReadablePath(beforeQuote, "win32")).toBe(true);
    expect(isSshReadablePath(single, "linux")).toBe(true);
    expect(isSshReadablePath(single, "win32")).toBe(true);
  });

  it("control: a plain path, one with a space, a $ alone and a ' alone are readable on both", () => {
    for (const p of ["/t/ab/kh", "/t/a b/kh", "/t/a$b/kh", "/t/a'b/kh"]) {
      expect(isSshReadablePath(p, "linux"), p).toBe(true);
      expect(isSshReadablePath(p, "win32"), p).toBe(true);
    }
  });
});

describe("writeKnownHosts", () => {
  it("writes every pin on its own line, newline-terminated, and removes its directory with both files on dispose", () => {
    const first = "[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfirst";
    const second = "deploy.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAsecond";
    const kh = writeKnownHosts([first, second]);
    try {
      expect(readFileSync(kh.file, "utf8")).toBe(`${first}\n${second}\n`);
      expect(existsSync(kh.globalFile)).toBe(true);
    } finally {
      kh.dispose();
    }
    expect(existsSync(kh.globalFile)).toBe(false);
    expect(existsSync(dirname(kh.file))).toBe(false);
  });

  // win32 keeps no POSIX mode bits: the 0600 and 0700 are judged off win32 alone.
  it.skipIf(process.platform === "win32")("the global file is 0600 in a 0700 directory", () => {
    const kh = writeKnownHosts([PIN]);
    try {
      expect(statSync(kh.globalFile).mode & 0o777).toBe(0o600);
      expect(statSync(dirname(kh.globalFile)).mode & 0o777).toBe(0o700);
    } finally {
      kh.dispose();
    }
  });
});

describe("the writers under a temporary directory the ssh client would not read as written", () => {
  it.each([
    { writer: "writeKnownHosts", write: () => writeKnownHosts([PIN]) },
    { writer: "writeIdentityFile", write: () => writeIdentityFile(PIN) },
  ])(
    "$writer under a temporary directory with a % throws FILE_IO_ERROR and leaves no file",
    async ({ write }) => {
      const root = mkdtempSync(join(tmpdir(), "harpoc-ssh-pct-"));
      const percent = join(root, "a%b");
      mkdirSync(percent);
      const saved = overrideTempEnv(percent);
      try {
        const err = await expectVaultError(write, ErrorCode.FILE_IO_ERROR);

        expect(err.message).toBe(UNREADABLE);
        expect(err.details).toBeUndefined();
        expect(readdirSync(percent)).toEqual([]);
      } finally {
        restoreTempEnv(saved);
        rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  it.skipIf(process.platform === "win32").each([
    { writer: "writeKnownHosts", write: () => writeKnownHosts([PIN]) },
    { writer: "writeIdentityFile", write: () => writeIdentityFile(PIN) },
  ])(
    "$writer under a temporary directory named with a doubled backslash throws FILE_IO_ERROR and leaves no file, the predicate judging by the host's platform (skipped on win32, where a backslash separates names)",
    async ({ write }) => {
      const root = mkdtempSync(join(tmpdir(), "harpoc-ssh-bs-"));
      const doubled = join(root, `a${BS}${BS}b`);
      mkdirSync(doubled);
      const saved = overrideTempEnv(doubled);
      try {
        expect(isSshReadablePath(join(doubled, "known_hosts"))).toBe(false);
        const err = await expectVaultError(write, ErrorCode.FILE_IO_ERROR);

        expect(err.message).toBe(UNREADABLE);
        expect(err.details).toBeUndefined();
        expect(readdirSync(doubled)).toEqual([]);
      } finally {
        restoreTempEnv(saved);
        rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );
});

const VALID_SSH = {
  type: "ssh",
  host: "deploy.example.com",
  user: "deploy",
  command: "whoami",
} as const;

const VALID_SFTP = {
  type: "sftp",
  host: "deploy.example.com",
  user: "deploy",
  operation: "list",
  remote_path: "/srv/reports",
} as const;

const PARITY: ReadonlyArray<readonly [string, unknown, boolean]> = [
  ["a lowercase host name", "deploy.example.com", true],
  ["an uppercase name", "Deploy.EXAMPLE.com", true],
  ["a name with _", "build_host.example", true],
  ["a leading digit", "1host.example", true],
  ["an IPv4 literal", "127.0.0.1", true],
  ["a one-character name", "a", true],
  ["a 255-character name", "a".repeat(255), true],
  ["a 256-character name", "a".repeat(256), false],
  ["the empty string", "", false],
  ["a leading .", ".example", false],
  ["a leading _", "_host.example", false],
  ["a leading -", "-oProxyCommand=x", false],
  ["a trailing line feed", "ok.example\n", false],
  ["an @ ahead of a name", "evil.example@ok.example", false],
  ["an ssh:// URI carrying a port", "ssh://evil.example:2222", false],
  ["a :port suffix", "ok.example:2222", false],
  ["a space", "ok example", false],
  ["a %-token in a host", "x%h.example", false],
  ["an IPv6 literal with a zone id", "fe80::1%eth0", false],
  ["a name outside ASCII", "ünï.example", false],
  ["a /", "a/b.example", false],
  ["brackets", "[ok.example]", false],
  ["a #", "ok.example#x", false],
  ["a %-token in a user", "x%hy", false],
  ["an environment expansion", "a$" + "{HOME}b", false],
  ["a :", "u:x", false],
  ["an @", "a@b", false],
  ["a : that ends sftp's host part", "evil.example:sub", false],
  ["an sftp:// URI", "sftp://x@evil.example:2222/", false],
  ["an @ and brackets", "u@[evil.example]", false],
  ["a number", 123, false],
  ["a boolean", true, false],
  ["null", null, false],
  ["undefined", undefined, false],
  ["an array holding a name", ["ok.example"], false],
];

describe("isSshName — parity with sshHostSchema and sshUserSchema: the parsed interfaces see no change", () => {
  it("control: the base ssh and sftp actions parse", () => {
    expect(sshActionSchema.safeParse(VALID_SSH).success).toBe(true);
    expect(sftpActionSchema.safeParse(VALID_SFTP).success).toBe(true);
  });

  it.each(PARITY)("%s", (_label, value, admitted) => {
    const isName = isSshName(value as string);
    expect(isName, "ssh host").toBe(
      sshActionSchema.safeParse({ ...VALID_SSH, host: value }).success,
    );
    expect(isName, "ssh user").toBe(
      sshActionSchema.safeParse({ ...VALID_SSH, user: value }).success,
    );
    expect(isName, "sftp host").toBe(
      sftpActionSchema.safeParse({ ...VALID_SFTP, host: value }).success,
    );
    expect(isName, "sftp user").toBe(
      sftpActionSchema.safeParse({ ...VALID_SFTP, user: value }).success,
    );
    expect(isName, "admitted").toBe(admitted);
  });
});

const NAMES_TEXT = "host and user must be names of letters, digits, '.', '_' and '-'";
const PORT_TEXT = "port must be an integer from 1 to 65535";

function targetText(
  target: { host: unknown; user: unknown; port?: unknown },
  options?: { portRequired: boolean },
): string | undefined {
  const refusal = sshTargetRefusal(target, options);
  return refusal === undefined ? undefined : VaultError.invalidSshConfig(refusal).message;
}

describe("sshTargetRefusal — the names, then the port", () => {
  const TARGET = { host: "deploy.example.com", user: "deploy" };

  it.each([
    ["absent", undefined],
    ["null", null],
    ["1", 1],
    ["22", 22],
    ["65535", 65_535],
  ])("a target whose port is %s passes", (_label, port) => {
    expect(targetText({ ...TARGET, port })).toBeUndefined();
  });

  it.each([
    ['the string "22"', "22"],
    ["0", 0],
    ["65536", 65_536],
    ["22.5", 22.5],
    ["an object", { port: 22 }],
    ["NaN", Number.NaN],
  ])("a port that is %s is refused in the port's words", (_label, port) => {
    expect(targetText({ ...TARGET, port })).toBe(PORT_TEXT);
  });

  it.each([
    ["a host that is no name", { host: "a b", user: "deploy" }],
    ["a user that is no name", { host: "deploy.example.com", user: "u:x" }],
    ["a host that is no string", { host: 5, user: "deploy" }],
  ])("%s is refused in the names' words", (_label, target) => {
    expect(targetText(target)).toBe(NAMES_TEXT);
  });

  it("the names are judged first: a name and a port both refused answer the names' words", () => {
    expect(targetText({ host: "a b", user: "deploy", port: 0 })).toBe(NAMES_TEXT);
    expect(targetText({ host: "deploy.example.com", user: "-l", port: "22" })).toBe(NAMES_TEXT);
  });

  it.each([
    ["absent", undefined],
    ["null", null],
  ])(
    "a port that is %s is refused in the port's words where the caller requires the port",
    (_label, port) => {
      expect(targetText({ ...TARGET, port }, { portRequired: true })).toBe(PORT_TEXT);
    },
  );

  it("a required port that is an integer from 1 to 65535 passes, and the names are still judged first", () => {
    expect(targetText({ ...TARGET, port: 22 }, { portRequired: true })).toBeUndefined();
    expect(targetText({ ...TARGET, port: 65_535 }, { portRequired: true })).toBeUndefined();
    expect(targetText({ host: "a b", user: "deploy" }, { portRequired: true })).toBe(NAMES_TEXT);
    expect(targetText({ ...TARGET, port: 0 }, { portRequired: true })).toBe(PORT_TEXT);
  });
});
