import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { expectAbsent } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  type BootstrapStandIns,
  drawKeyLine,
  KEY_TYPES_OF_10_6P2,
  KEY_TYPES_WITHOUT_HYBRID,
  makeBootstrapStandIns,
  runBootstrapScript,
} from "./__fixtures__/bootstrap-standins.js";
import { KEY_HYBRID, SSH_PUBLIC_KEY_VECTORS } from "./__fixtures__/ssh-public-keys.js";
import {
  type BootstrapStatus,
  bootstrapStdin,
  readBootstrapStatus,
} from "./ssh-injector-bootstrap-script.js";

const PREFIX = "harpoc-bootstrap-v1";
const FRAMELESS = `\n${PREFIX} - not_attempted not_attempted\n`;
const RULE = "#1000 ALL=(ALL:ALL) NOPASSWD: ALL\n";
const OTHER_KEY = "ssh-rsa AAAAB3OTHER other@host";
const HYBRID = "ssh-mldsa44-ed25519";
const VERSION_ASKED = "ssh -V stdin=0";
const ASKED = [VERSION_ASKED, "ssh -Q key stdin=0"];
const UNSUPPORTED: BootstrapStatus = { dropIn: "not_attempted", key: "unsupported" };

interface HostClient {
  keys: readonly string[];
  exit?: number;
  version?: string;
  /** What of it the script starts. */
  started?: readonly string[];
}

const CLIENTS_WITHOUT_THE_TYPE: readonly (readonly [string, HostClient])[] = [
  ["lists the types of an older release", { keys: KEY_TYPES_WITHOUT_HYBRID }],
  [
    "lists of the type the certificate's name alone",
    { keys: [...KEY_TYPES_WITHOUT_HYBRID, `${HYBRID}-cert`] },
  ],
  [
    "lists of the type the experimental names of 10.4 and 10.5 alone",
    {
      keys: [
        ...KEY_TYPES_WITHOUT_HYBRID,
        `${HYBRID}@openssh.com`,
        `${HYBRID}-cert-v01@openssh.com`,
      ],
    },
  ],
  ["fails", { keys: [], exit: 255 }],
  [
    "exits 127 without a word, as where the host has no ssh",
    { keys: [], exit: 127, version: "", started: [VERSION_ASKED] },
  ],
  ["answers an empty list", { keys: [] }],
  ["prints the type and then fails", { keys: KEY_TYPES_OF_10_6P2, exit: 255 }],
  [
    "names another make as its version",
    { keys: KEY_TYPES_OF_10_6P2, version: "Dropbear v2025.88", started: [VERSION_ASKED] },
  ],
  [
    "names OpenSSH behind another make",
    {
      keys: KEY_TYPES_OF_10_6P2,
      version: "Another_1.0, as OpenSSH_10.6p2",
      started: [VERSION_ASKED],
    },
  ],
];

const CALLED_BY_THE_SCRIPT: readonly string[] = [
  "umask",
  "echo",
  "read",
  "command",
  "id",
  "printf",
  "sudo",
  "mkdir",
  "chmod",
  "true",
];
const CALLED_BY_THE_ROOT_STEP: readonly string[] = [
  "umask",
  "read",
  "rm",
  "echo",
  "visudo",
  "chmod",
  "mv",
];

// The rows under bash need one here: Debian, Ubuntu and macOS have it.
const BASH = "/bin/bash";

function drawFrame(): string {
  return randomBytes(18).toString("base64url");
}

function mode(path: string): number {
  return statSync(path).mode & 0o777;
}

interface Ran {
  stdout: string;
  log: string[];
  status: BootstrapStatus | null;
}

describe.skipIf(process.platform === "win32")(
  "the bootstrap script under the leg's /bin/sh, against the stand-ins (no POSIX /bin/sh on win32; the bootstrap is refused on a Windows vault host)",
  () => {
    let s: BootstrapStandIns;
    let frame: string;
    let key: string;

    beforeEach(() => {
      s = makeBootstrapStandIns();
      frame = drawFrame();
      key = drawKeyLine();
    });

    afterEach(() => {
      s.dispose();
    });

    const sshDir = (): string => join(s.home, ".ssh");
    const keysFile = (): string => join(s.home, ".ssh", "authorized_keys");
    const dropIn = (): string => join(s.sudoersDir, "harpoc-1000");
    const withFlag = (password: string = s.password, f: string = frame): Buffer =>
      bootstrapStdin(f, key, Buffer.from(password));
    const keysBefore = (text: string): void => {
      mkdirSync(sshDir(), { mode: 0o700 });
      writeFileSync(keysFile(), text, { mode: 0o600 });
    };

    /** bash under the name `sh`, as a host has it whose `/bin/sh` it is. */
    const bashAsSh = (): string => {
      const sh = join(s.dir, "sh");
      symlinkSync(BASH, sh);
      return sh;
    };
    /** bash as `sh`, handed one function by its environment: it logs its call and fails. */
    const bashAsShWithFunction = (name: string): string => {
      const launcher = join(s.dir, "with-function");
      writeFileSync(
        launcher,
        [
          `#!${BASH}`,
          `${name}() { builtin echo "function ${name}" >>"${s.dir}/log"; return 1; }`,
          `export -f ${name}`,
          `exec ${bashAsSh()} "$@"`,
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
      chmodSync(launcher, 0o755);
      return launcher;
    };
    /** The stand-in `sudo` starts the root step under `shell` in place of `/bin/sh`. */
    const rootStepUnder = (shell: string): void => {
      const sudo = join(s.dir, "bin", "sudo");
      const parts = readFileSync(sudo, "utf8").split('exec "$4" ');
      expect(parts).toHaveLength(2);
      writeFileSync(sudo, parts.join(`exec ${shell} `));
    };
    const logOfWritten = (): string[] => [
      "id -u stdin=0",
      `sudo read=${String(s.password.length)}`,
      `visudo -c -f ${s.dir}/sudoers.d/harpoc-1000.tmp stdin=0`,
      `visudo -c -f ${s.dir}/sudoers stdin=0`,
    ];
    /** The command on a `PATH` of the two programs a key's step starts and nothing else. */
    const commandWithoutSsh = (): string => {
      const tools = join(s.dir, "tools");
      mkdirSync(tools);
      for (const tool of ["mkdir", "chmod"]) {
        symlinkSync(
          [`/usr/bin/${tool}`, `/bin/${tool}`].find((path) => existsSync(path)) as string,
          join(tools, tool),
        );
      }
      return s.command
        .split(`PATH=${s.dir}/bin:/usr/sbin:/usr/bin:/sbin:/bin;`)
        .join(`PATH=${tools};`);
    };

    async function run(
      input: Buffer,
      options: {
        startup?: string;
        home?: string;
        frame?: string;
        secret?: string;
        command?: string;
      } = {},
    ): Promise<Ran> {
      const before = s.log().length;
      const result = await runBootstrapScript(
        options.command ?? s.command,
        options.home ?? s.home,
        input,
        options.startup,
      );
      const log = s.log();
      expectAbsent(result.stdout, options.secret ?? s.password, "the script's output");
      expectAbsent(log.join("\n"), options.secret ?? s.password, "the stand-ins' log");
      expectAbsent(result.stderr, options.secret ?? s.password, "the script's error stream");
      expect(result.stderr).toBe("");
      expect(result.code).toBe(0);
      return {
        stdout: result.stdout,
        log: log.slice(before),
        status: readBootstrapStatus(result.stdout, options.frame ?? frame, (t) => t),
      };
    }

    it("without the flag the key is installed", async () => {
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(mode(sshDir())).toBe(0o700);
      expect(mode(keysFile())).toBe(0o600);
      expect(readFileSync(keysFile(), "utf8")).toBe(`${key}\n`);
      expect(r.log).toEqual([]);
    });

    it("a second run finds the key", async () => {
      await run(bootstrapStdin(frame, key));
      const before = readFileSync(keysFile());
      const second = drawFrame();
      const r = await run(bootstrapStdin(second, key), { frame: second });
      expect(r.status).toEqual({ dropIn: "not_asked", key: "present" });
      expect(readFileSync(keysFile()).equals(before)).toBe(true);
    });

    it("with the flag the drop-in is written before the key", async () => {
      const r = await run(withFlag());
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
      expect(readFileSync(dropIn(), "utf8")).toBe(RULE);
      expect(mode(dropIn())).toBe(0o440);
      expect(readFileSync(keysFile(), "utf8")).toBe(`${key}\n`);
      expect(r.log).toEqual([
        "id -u stdin=0",
        `sudo read=${String(s.password.length)}`,
        `visudo -c -f ${s.dir}/sudoers.d/harpoc-1000.tmp stdin=0`,
        `visudo -c -f ${s.dir}/sudoers stdin=0`,
      ]);
    });

    it("a second run with the flag leaves the drop-in", async () => {
      await run(withFlag());
      const before = readFileSync(dropIn());
      const second = drawFrame();
      const r = await run(withFlag(s.password, second), { frame: second });
      expect(r.status).toEqual({ dropIn: "present", key: "present" });
      expect(r.log).toEqual(["id -u stdin=0", `sudo read=${String(s.password.length)}`]);
      expect(readFileSync(dropIn()).equals(before)).toBe(true);
    });

    it.each([
      ["holds the rule among other lines", `Defaults:#1000 !lecture\n${RULE}# kept\n`, "present"],
      ["holds other text", "#1000 ALL=(ALL) ALL\n", "written"],
    ] as const)(
      "a drop-in that holds the rule among other lines is left; one that holds other text is replaced: %s",
      async (_label, text, word) => {
        writeFileSync(dropIn(), text, { mode: 0o440 });
        const r = await run(withFlag());
        expect(r.status).toEqual({ dropIn: word, key: "installed" });
        expect(readFileSync(dropIn(), "utf8")).toBe(word === "present" ? text : RULE);
        expect(readdirSync(s.sudoersDir)).toEqual(["harpoc-1000"]);
      },
    );

    it("a sudo that asks for no password: the password line does not reach the root step's commands", async () => {
      s.set("sudo.mode", "nopasswd");
      const r = await run(withFlag());
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
      expect(r.log).toEqual([
        "id -u stdin=0",
        "sudo read=none",
        `visudo -c -f ${s.dir}/sudoers.d/harpoc-1000.tmp stdin=0`,
        `visudo -c -f ${s.dir}/sudoers stdin=0`,
      ]);
    });

    it.each([
      ["outside-after", "outside-after", false],
      ["outside-before", "outside-before", true],
      ["a wrong password", "password", false],
    ] as const)(
      "both ways a sudo refuses, and a wrong password: %s",
      async (_label, sudoMode, unread) => {
        s.set("sudo.mode", sudoMode);
        if (sudoMode === "password") s.set("sudo.password", drawFrame());
        const r = await run(withFlag());
        expect(r.status).toEqual({ dropIn: "refused", key: "not_attempted" });
        expect(existsSync(sshDir())).toBe(false);
        expect(readdirSync(s.sudoersDir)).toEqual([]);
        expect(r.log).toEqual([
          "id -u stdin=0",
          unread ? "sudo read=none" : `sudo read=${String(s.password.length)}`,
        ]);
      },
    );

    it("a temporary file visudo refuses", async () => {
      s.set("visudo.file", "1");
      const r = await run(withFlag());
      expect(r.status).toEqual({ dropIn: "refused", key: "not_attempted" });
      expect(readdirSync(s.sudoersDir)).toEqual([]);
      expect(existsSync(sshDir())).toBe(false);
    });

    it("a whole configuration visudo refuses: the drop-in is removed again", async () => {
      s.set("visudo.whole", "1");
      const r = await run(withFlag());
      expect(r.status).toEqual({ dropIn: "refused", key: "not_attempted" });
      expect(readdirSync(s.sudoersDir)).toEqual([]);
      expect(existsSync(sshDir())).toBe(false);
    });

    it.each(["", "0", "00", "010", "abc", "10 0", "-1"])(
      "a SUDO_UID that is no number: %j",
      async (uid) => {
        s.set("sudo.uid", uid);
        const r = await run(withFlag());
        expect(r.status).toEqual({ dropIn: "refused", key: "not_attempted" });
        expect(readdirSync(s.sudoersDir)).toEqual([]);
        expect(r.log.some((line) => line.startsWith("visudo"))).toBe(false);
      },
    );

    it("a stale temporary file is replaced", async () => {
      writeFileSync(`${dropIn()}.tmp`, "other text\n", { mode: 0o600 });
      const r = await run(withFlag());
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
      expect(readdirSync(s.sudoersDir)).toEqual(["harpoc-1000"]);
      expect(readFileSync(dropIn(), "utf8")).toBe(RULE);
    });

    it("a user who is root starts no sudo", async () => {
      s.set("id.uid", "0");
      const r = await run(withFlag());
      expect(r.status).toEqual({ dropIn: "present", key: "installed" });
      expect(r.log).toEqual(["id -u stdin=0"]);
      expect(readdirSync(s.sudoersDir)).toEqual([]);
    });

    it("every program after the reads has the null device", async () => {
      const r = await run(Buffer.concat([withFlag(), Buffer.from("a fourth line\n")]));
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
      expect(r.log[0]).toBe("id -u stdin=0");
    });

    it.each([
      ["another prefix", (f: string) => `harpoc-bootstrap-v2 ${f} key\n`],
      ["another mode word", (f: string) => `${PREFIX} ${f} keys\n`],
      ["no mode word", (f: string) => `${PREFIX} ${f}\n`],
      ["a fourth word", (f: string) => `${PREFIX} ${f} key key\n`],
      ["23 characters", (f: string) => `${PREFIX} ${f.slice(1)} key\n`],
      ["a + in the part", (f: string) => `${PREFIX} +${f.slice(1)} key\n`],
      ["a * in the part", (f: string) => `${PREFIX} *${f.slice(1)} key\n`],
      ["two blanks", (f: string) => `${PREFIX} ${f}  key\n`],
      ["a leading blank", (f: string) => ` ${PREFIX} ${f} key\n`],
      ["the part and the mode word without the prefix", (f: string) => `${f} key\n`],
    ])("a framing line the script does not accept: %s", async (_label, framing) => {
      const r = await run(Buffer.from(`${framing(frame)}${key}\n`));
      expect(r.stdout).toBe(FRAMELESS);
      expect(r.status).toBeNull();
      expect(existsSync(sshDir())).toBe(false);
      expect(r.log).toEqual([]);
    });

    it.each([
      ["no line feed", (f: string) => `${PREFIX} ${f} key`],
      ["the empty input", () => ""],
    ])("a framing line the script does not accept: %s", async (_label, input) => {
      const r = await run(Buffer.from(input(frame)));
      expect(r.stdout).toBe(FRAMELESS);
      expect(r.status).toBeNull();
      expect(existsSync(sshDir())).toBe(false);
      expect(r.log).toEqual([]);
    });

    it.each(
      ["IFS= read -r x; ", "IFS= read -r x; IFS= read -r x; ", "/bin/cat >/dev/null; "].flatMap(
        (startup) => [[startup, "without the flag"] as const, [startup, "with the flag"] as const],
      ),
    )("an input a start-up file shortened: %j, %s", async (startup, flag) => {
      const input = flag === "with the flag" ? withFlag() : bootstrapStdin(frame, key);
      const r = await run(input, { startup });
      expect(r.stdout).toBe(FRAMELESS);
      expect(existsSync(sshDir())).toBe(false);
      expect(readdirSync(s.sudoersDir)).toEqual([]);
      expect(r.log).toEqual([]);
    });

    it("text a start-up file printed without a line feed", async () => {
      const r = await run(bootstrapStdin(frame, key), { startup: 'printf "Welcome to host"; ' });
      expect(r.stdout).toBe(`Welcome to host\n${PREFIX} ${frame} not_asked installed\n`);
    });

    it.each([
      ["an option in front", (k: string) => `no-pty ${k}`],
      ["a comment", (k: string) => `${k} me@host`],
      ["a second field", (k: string) => `${k} ${k.slice(12, 40)}`],
      ["ssh-dss", (k: string) => `ssh-dss ${k.slice(12)}`],
      ["the type alone", () => "ssh-ed25519"],
      ["an empty field", () => "ssh-ed25519 "],
      ["a * in the field", (k: string) => `${k.slice(0, 40)}*${k.slice(40)}`],
      ["a leading blank", (k: string) => ` ${k}`],
      ["a trailing blank", (k: string) => `${k} `],
      ["the password as the key line", (_k: string, password: string) => password],
    ])("a key line the script does not accept: %s", async (_label, make) => {
      const input = bootstrapStdin(frame, make(key, s.password), Buffer.from(s.password));
      const r = await run(input);
      expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted not_attempted\n`);
      expect(r.status).toEqual({ dropIn: "not_attempted", key: "not_attempted" });
      expect(existsSync(sshDir())).toBe(false);
      expect(r.log).toEqual([]);
    });

    it.each([
      ["without a password line", ""],
      ["with an empty one", "\n"],
    ])("the flag without a password line, and with an empty one: %s", async (_label, third) => {
      const r = await run(Buffer.from(`${PREFIX} ${frame} sudoers\n${key}\n${third}`));
      expect(r.status).toEqual({ dropIn: "not_attempted", key: "not_attempted" });
      expect(existsSync(sshDir())).toBe(false);
      expect(r.log).toEqual([]);
    });

    it("an authorized_keys without a final line feed", async () => {
      keysBefore(OTHER_KEY);
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${OTHER_KEY}\n${key}\n`);
    });

    it.each([
      ["the last line without a line feed", (k: string) => `${OTHER_KEY}\n${k}`],
      ["with a comment behind a space", (k: string) => `${k} me@host\n`],
      ["with a comment behind a tab", (k: string) => `${k}\tme@host\n`],
    ])("a key that is there is left: %s", async (_label, make) => {
      keysBefore(make(key));
      const before = readFileSync(keysFile());
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "present" });
      expect(readFileSync(keysFile()).equals(before)).toBe(true);
    });

    it.each([
      ["behind an option", (k: string) => `no-pty ${k}\n`],
      ["a longer key", (k: string) => `${k}AAAA\n`],
    ])("a key behind an option, and a longer key, are not the key: %s", async (_label, make) => {
      const text = make(key);
      keysBefore(text);
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${text}${key}\n`);
    });

    it("an authorized_keys with carriage returns: the key behind CR LF line ends is not the key", async () => {
      const text = `${OTHER_KEY}\r\n${key}\r\n`;
      keysBefore(text);
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${text}${key}\n`);
    });

    it("a file of 50 000 lines is read twice within the deadline", async () => {
      const lines = Array.from(
        { length: 50_000 },
        () => `ssh-ed25519 ${randomBytes(24).toString("base64")}\n`,
      ).join("");
      keysBefore(lines);
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${lines}${key}\n`);
    });

    it("the modes are tightened", async () => {
      keysBefore(`${OTHER_KEY}\n`);
      chmodSync(sshDir(), 0o755);
      chmodSync(keysFile(), 0o644);
      const r = await run(bootstrapStdin(frame, key));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(mode(sshDir())).toBe(0o700);
      expect(mode(keysFile())).toBe(0o600);
    });

    it.each([
      ["authorized_keys a directory", "dir"],
      [".ssh a file", "file"],
      ["HOME handed as rel", "relative"],
    ] as const)("a file that cannot be written is failed: %s", async (_label, kind) => {
      if (kind === "dir") mkdirSync(keysFile(), { recursive: true });
      if (kind === "file") writeFileSync(sshDir(), "");
      const r = await run(
        bootstrapStdin(frame, key),
        kind === "relative" ? { home: "rel", startup: `cd ${s.dir}; ` } : {},
      );
      expect(r.status).toEqual({ dropIn: "not_asked", key: "failed" });
      expect(existsSync(join(s.dir, "rel"))).toBe(false);
    });

    it.each([
      ["a leading and a trailing blank", (r: string) => ` ${r} `],
      ["one beginning -n ", (r: string) => `-n ${r}`],
      ["one holding \\c%s\\\\", (r: string) => `${r}\\c%s\\\\`],
    ])("the password reaches sudo byte for byte: %s", async (_label, make) => {
      const password = make(drawFrame());
      s.set("sudo.password", password);
      const r = await run(withFlag(password), { secret: password });
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
    });

    it("a hybrid key is installed where the host's ssh lists its type", async () => {
      const r = await run(bootstrapStdin(frame, KEY_HYBRID));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${KEY_HYBRID}\n`);
      expect(r.log).toEqual(ASKED);
    });

    it("with the flag the host is asked for a hybrid key's type before the sudoers step", async () => {
      const r = await run(bootstrapStdin(frame, KEY_HYBRID, Buffer.from(s.password)));
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${KEY_HYBRID}\n`);
      expect(r.log).toEqual([
        ...ASKED,
        "id -u stdin=0",
        `sudo read=${String(s.password.length)}`,
        `visudo -c -f ${s.dir}/sudoers.d/harpoc-1000.tmp stdin=0`,
        `visudo -c -f ${s.dir}/sudoers stdin=0`,
      ]);
    });

    it.each(
      CLIENTS_WITHOUT_THE_TYPE.flatMap(([label, client]) => [
        [label, "without the flag", client] as const,
        [label, "with the flag", client] as const,
      ]),
    )(
      "a hybrid key on a host whose ssh %s, %s: nothing is installed and no sudo is started",
      async (_label, flag, { keys, exit, version, started = ASKED }) => {
        s.hostKeyTypes(keys, exit, version);
        const password = flag === "with the flag" ? Buffer.from(s.password) : undefined;
        const r = await run(bootstrapStdin(frame, KEY_HYBRID, password));
        expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted unsupported\n`);
        expect(r.status).toEqual(UNSUPPORTED);
        expect(existsSync(keysFile())).toBe(false);
        expect(existsSync(sshDir())).toBe(false);
        expect(readdirSync(s.sudoersDir)).toEqual([]);
        expect(r.log).toEqual(started);
      },
    );

    it.each(["*", "ssh-mldsa44-ed2551?", "[s]sh-mldsa44-ed25519"])(
      "a list's word is no path name: %s, beside a file of the type's name in the login directory",
      async (word) => {
        writeFileSync(join(s.home, HYBRID), "");
        s.hostKeyTypes([...KEY_TYPES_WITHOUT_HYBRID, word]);
        const r = await run(bootstrapStdin(frame, KEY_HYBRID, Buffer.from(s.password)), {
          startup: `cd ${s.home}; `,
        });
        expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted unsupported\n`);
        expect(existsSync(sshDir())).toBe(false);
        expect(readdirSync(s.sudoersDir)).toEqual([]);
        expect(r.log).toEqual(ASKED);
      },
    );

    it.skipIf(!existsSync(BASH))(
      "a function named ssh is not the host's client, under bash as /bin/sh (skipped where no /bin/bash stands)",
      async () => {
        const launcher = join(s.dir, "with-function");
        writeFileSync(
          launcher,
          [
            `#!${BASH}`,
            `ssh() { echo "function $*" >>"${s.dir}/log"; case $1 in -V) echo OpenSSH_10.6p2 ;; *) echo ${HYBRID} ;; esac; }`,
            "export -f ssh",
            `exec ${bashAsSh()} "$@"`,
            "",
          ].join("\n"),
          { mode: 0o755 },
        );
        chmodSync(launcher, 0o755);
        const command = s.command.replace("/bin/sh -c ", `${launcher} -c `);
        const r = await run(bootstrapStdin(frame, KEY_HYBRID, Buffer.from(s.password)), {
          command,
        });
        expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted unsupported\n`);
        expect(existsSync(sshDir())).toBe(false);
        expect(readdirSync(s.sudoersDir)).toEqual([]);
        expect(r.log).toEqual([]);
      },
    );

    it("no file named ssh on the script's PATH: a hybrid key is refused, an Ed25519 key installed", async () => {
      const command = commandWithoutSsh();
      const r = await run(bootstrapStdin(frame, KEY_HYBRID), { command });
      expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted unsupported\n`);
      expect(existsSync(sshDir())).toBe(false);
      const other = await run(bootstrapStdin(frame, key), { command });
      expect(other.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${key}\n`);
    });

    describe("under bash as /bin/sh with errexit forced by an exported SHELLOPTS (skipped where no /bin/bash stands)", () => {
      const forced = (command: string): string =>
        command.replace("/bin/sh -c ", `/usr/bin/env SHELLOPTS=errexit ${bashAsSh()} -c `);

      it.skipIf(!existsSync(BASH)).each(["without the flag", "with the flag"])(
        "no file named ssh on the script's PATH, %s: the status line, nothing installed, nothing started",
        async (flag) => {
          const password = flag === "with the flag" ? Buffer.from(s.password) : undefined;
          const r = await run(bootstrapStdin(frame, KEY_HYBRID, password), {
            command: forced(commandWithoutSsh()),
          });
          expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted unsupported\n`);
          expect(existsSync(sshDir())).toBe(false);
          expect(readdirSync(s.sudoersDir)).toEqual([]);
          expect(r.log).toEqual([]);
        },
      );

      it.skipIf(!existsSync(BASH)).each(CLIENTS_WITHOUT_THE_TYPE)(
        "an ssh that %s: the status line",
        async (_label, client) => {
          s.hostKeyTypes(client.keys, client.exit, client.version);
          const r = await run(bootstrapStdin(frame, KEY_HYBRID), { command: forced(s.command) });
          expect(r.stdout).toBe(`\n${PREFIX} ${frame} not_attempted unsupported\n`);
          expect(existsSync(sshDir())).toBe(false);
          expect(r.log).toEqual(client.started ?? ASKED);
        },
      );

      it.skipIf(!existsSync(BASH))(
        "with the flag the drop-in is written and the key installed behind it",
        async () => {
          const r = await run(withFlag(), { command: forced(s.command) });
          expect(r.status).toEqual({ dropIn: "written", key: "installed" });
          expect(readFileSync(dropIn(), "utf8")).toBe(RULE);
          expect(readFileSync(keysFile(), "utf8")).toBe(`${key}\n`);
          expect(r.log).toEqual(logOfWritten());
        },
      );

      // It holds the root step's own `set +e` from bash 5.1 on: an older one, the 3.2 of macOS among
      // them, goes on past the failed read of an absent drop-in without it.
      it.skipIf(!existsSync(BASH))(
        "the root step's own shell under it, as where sudo hands the variable on: the drop-in is written",
        async () => {
          rootStepUnder(`/usr/bin/env SHELLOPTS=errexit ${bashAsSh()}`);
          const r = await run(withFlag());
          expect(r.status).toEqual({ dropIn: "written", key: "installed" });
          expect(readFileSync(dropIn(), "utf8")).toBe(RULE);
          expect(r.log).toEqual(logOfWritten());
        },
      );

      it.skipIf(!existsSync(BASH))("a sudo that refuses: the status line", async () => {
        s.set("sudo.mode", "outside-after");
        const r = await run(withFlag(), { command: forced(s.command) });
        expect(r.status).toEqual({ dropIn: "refused", key: "not_attempted" });
        expect(existsSync(sshDir())).toBe(false);
      });

      it.skipIf(!existsSync(BASH))("a .ssh that is a file: the status line", async () => {
        writeFileSync(sshDir(), "");
        const r = await run(bootstrapStdin(frame, key), { command: forced(s.command) });
        expect(r.status).toEqual({ dropIn: "not_asked", key: "failed" });
      });
    });

    describe("a function in the environment of bash as /bin/sh does not answer for a name the script calls (skipped where no /bin/bash stands)", () => {
      it.skipIf(!existsSync(BASH)).each(CALLED_BY_THE_SCRIPT)("%s", async (name) => {
        const launcher = bashAsShWithFunction(name);
        const r = await run(withFlag(), {
          command: s.command.replace("/bin/sh -c ", `${launcher} -c `),
        });
        expect(r.status).toEqual({ dropIn: "written", key: "installed" });
        expect(readFileSync(keysFile(), "utf8")).toBe(`${key}\n`);
        expect(r.log).toEqual(logOfWritten());
      });

      it.skipIf(!existsSync(BASH)).each(CALLED_BY_THE_ROOT_STEP)(
        "%s, of the root step's shell",
        async (name) => {
          rootStepUnder(bashAsShWithFunction(name));
          writeFileSync(dropIn(), "#1000 ALL=(ALL) ALL\n", { mode: 0o440 });
          const r = await run(withFlag());
          expect(r.status).toEqual({ dropIn: "written", key: "installed" });
          expect(readFileSync(dropIn(), "utf8")).toBe(RULE);
          expect(r.log).toEqual(logOfWritten());
        },
      );
    });

    it("a hybrid key that authorized_keys holds already is not reported present by a host whose ssh does not list its type", async () => {
      keysBefore(`${KEY_HYBRID}\n`);
      s.hostKeyTypes(KEY_TYPES_WITHOUT_HYBRID);
      const r = await run(bootstrapStdin(frame, KEY_HYBRID));
      expect(r.status).toEqual(UNSUPPORTED);
      expect(readFileSync(keysFile(), "utf8")).toBe(`${KEY_HYBRID}\n`);
    });

    it.each([
      ["a comment", `${KEY_HYBRID} me@host`],
      ["the certificate's type", KEY_HYBRID.replace(HYBRID, `${HYBRID}-cert`)],
      ["the experimental type", KEY_HYBRID.replace(HYBRID, `${HYBRID}@openssh.com`)],
    ])("a hybrid key line the script does not accept starts no ssh: %s", async (_label, line) => {
      s.hostKeyTypes([...KEY_TYPES_OF_10_6P2, `${HYBRID}@openssh.com`]);
      const r = await run(bootstrapStdin(frame, line, Buffer.from(s.password)));
      expect(r.status).toEqual({ dropIn: "not_attempted", key: "not_attempted" });
      expect(existsSync(sshDir())).toBe(false);
      expect(r.log).toEqual([]);
    });

    it.each(
      SSH_PUBLIC_KEY_VECTORS.filter(({ type }) => type !== HYBRID).map(
        ({ type, line }) => [type, line] as const,
      ),
    )("a key of any other type never starts ssh -Q: %s", async (_type, line) => {
      s.hostKeyTypes([], 127);
      const r = await run(bootstrapStdin(frame, line));
      expect(r.status).toEqual({ dropIn: "not_asked", key: "installed" });
      expect(readFileSync(keysFile(), "utf8")).toBe(`${line}\n`);
      expect(r.log).toEqual([]);
    });

    it("the script uses its own PATH", async () => {
      const planted = join(s.dir, "planted");
      mkdirSync(planted);
      writeFileSync(join(planted, "sudo"), `#!/bin/sh\necho planted >>"${s.dir}/log"\n`, {
        mode: 0o755,
      });
      chmodSync(join(planted, "sudo"), 0o755);
      const r = await run(withFlag(), {
        startup: `PATH=${planted}:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; `,
      });
      expect(r.status).toEqual({ dropIn: "written", key: "installed" });
      expect(r.log.includes("planted")).toBe(false);
    });
  },
);
