import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BOOTSTRAP_REMOTE_COMMAND } from "../ssh-injector-bootstrap-script.js";

const SUDO: readonly string[] = [
  "#!/bin/sh",
  "d=${0%/bin/sudo}",
  'mode=$(cat "$d/sudo.mode")',
  'case "$#:$1:$2:$3:$4:$5" in "6:-S:-p::/bin/sh:-c") ;; *) echo "sudo bad-arguments" >>"$d/log"; exit 2 ;; esac',
  "line=",
  "case $mode in",
  '  password|outside-after) IFS= read -r line; echo "sudo read=${#line}" >>"$d/log" ;;',
  '  *) echo "sudo read=none" >>"$d/log" ;;',
  "esac",
  "case $mode in",
  "  outside-after|outside-before) exit 1 ;;",
  '  password) case $line in "$(cat "$d/sudo.password")") ;; *) exit 1 ;; esac ;;',
  "esac",
  'SUDO_UID=$(cat "$d/sudo.uid")',
  "export SUDO_UID",
  'exec "$4" "$5" "$6"',
];

const VISUDO: readonly string[] = [
  "#!/bin/sh",
  "d=${0%/bin/visudo}",
  "n=$(cat | wc -c)",
  'echo "visudo $* stdin=$(echo $n)" >>"$d/log"',
  'case "$#:$1:$2" in "3:-c:-f")',
  '  case $3 in "$d/sudoers") exit "$(cat "$d/visudo.whole")" ;; *) exit "$(cat "$d/visudo.file")" ;; esac ;;',
  "esac",
  "exit 2",
];

const ID: readonly string[] = [
  "#!/bin/sh",
  "d=${0%/bin/id}",
  "n=$(cat | wc -c)",
  'echo "id $* stdin=$(echo $n)" >>"$d/log"',
  'cat "$d/id.uid"',
];

const SSH: readonly string[] = [
  "#!/bin/sh",
  "d=${0%/bin/ssh}",
  "n=$(cat | wc -c)",
  'echo "ssh $* stdin=$(echo $n)" >>"$d/log"',
  '[ -s "$d/ssh.version" ] || exit "$(cat "$d/ssh.exit")"',
  'case "$#:$1:$2" in',
  '  "1:-V:") cat "$d/ssh.version" >&2; exit 0 ;;',
  '  "2:-Q:key") cat "$d/ssh.keys"; exit "$(cat "$d/ssh.exit")" ;;',
  "esac",
  "exit 2",
];

const STAND_IN_DIR = /^[A-Za-z0-9._/-]+$/;
const SCRIPT_DEADLINE_MS = 20_000;

function refuseStandInDir(dir: string): void {
  if (!STAND_IN_DIR.test(dir)) {
    throw new Error("stand-ins: the directory holds a character outside A-Z a-z 0-9 . _ / -");
  }
}

export function drawKeyLine(): string {
  return `ssh-ed25519 ${randomBytes(51).toString("base64")}`;
}

/** What `ssh -V` of OpenSSH 10.6p2 prints, on its standard error. */
const VERSION_OF_10_6P2 = "OpenSSH_10.6p2, OpenSSL 3.0.22 25 Aug 2026";

/** What its `ssh -Q key` prints, one name a line. */
export const KEY_TYPES_OF_10_6P2: readonly string[] = [
  "ssh-ed25519",
  "ssh-ed25519-cert-v01@openssh.com",
  "sk-ssh-ed25519@openssh.com",
  "sk-ssh-ed25519-cert-v01@openssh.com",
  "ssh-mldsa44-ed25519",
  "ssh-mldsa44-ed25519-cert",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp256-cert-v01@openssh.com",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp384-cert-v01@openssh.com",
  "ecdsa-sha2-nistp521",
  "ecdsa-sha2-nistp521-cert-v01@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
  "ssh-rsa",
  "ssh-rsa-cert-v01@openssh.com",
];

/** The same list without the hybrid type's two names, as an older host prints it. */
export const KEY_TYPES_WITHOUT_HYBRID: readonly string[] = KEY_TYPES_OF_10_6P2.filter(
  (name) => !name.startsWith("ssh-mldsa44-ed25519"),
);

/**
 * The constant with three of its texts replaced — the `PATH`, the drop-in directory and the main
 * sudoers file's path —, so that it runs against the stand-ins in `dir`:
 * each text must occur as often as the constant has it, and nothing under `/etc/` may be left.
 */
export function standInCommand(command: string, dir: string): string {
  refuseStandInDir(dir);
  const replacements: readonly [string, number, string][] = [
    ["PATH=/usr/sbin:/usr/bin:/sbin:/bin;", 2, `PATH=${dir}/bin:/usr/sbin:/usr/bin:/sbin:/bin;`],
    ["D=/etc/sudoers.d;", 1, `D=${dir}/sudoers.d;`],
    ["visudo -c -f /etc/sudoers ||", 1, `visudo -c -f ${dir}/sudoers ||`],
  ];
  for (const [text, count] of replacements) {
    const found = command.split(text).length - 1;
    if (found !== count) {
      throw new Error(`stand-ins: "${text}" occurs ${String(found)} times, not ${String(count)}`);
    }
  }
  let result = command;
  for (const [text, , replacement] of replacements) result = result.split(text).join(replacement);
  if (result.includes("/etc/")) throw new Error("stand-ins: the command still names /etc/");
  return result;
}

export interface BootstrapStandIns {
  dir: string;
  home: string;
  sudoersDir: string;
  command: string;
  password: string;
  uid: string;
  set(
    name: "sudo.mode" | "sudo.uid" | "sudo.password" | "id.uid" | "visudo.file" | "visudo.whole",
    value: string,
  ): void;
  /**
   * The names the stand-in `ssh -Q key` prints, one a line, and its exit status, then what its `-V`
   * answers; with an empty version it exits with that status and without a word, whatever it is asked.
   */
  hostKeyTypes(names: readonly string[], exit?: number, version?: string): void;
  log(): string[];
  dispose(): void;
}

/**
 * A directory of its own with the stand-in `sudo`, `visudo`, `id` and `ssh`, a home and a drop-in
 * directory; the `ssh` lists the key types of 10.6p2 until a row sets others.
 */
export function makeBootstrapStandIns(): BootstrapStandIns {
  refuseStandInDir(join(realpathSync(tmpdir()), "harpoc-bootstrap-"));
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-bootstrap-")));
  const home = join(dir, "home");
  const sudoersDir = join(dir, "sudoers.d");
  const bin = join(dir, "bin");
  for (const sub of [home, sudoersDir, bin]) mkdirSync(sub);
  for (const [name, lines] of [
    ["sudo", SUDO],
    ["visudo", VISUDO],
    ["id", ID],
    ["ssh", SSH],
  ] as const) {
    const file = join(bin, name);
    writeFileSync(file, `${lines.join("\n")}\n`, { mode: 0o755 });
    chmodSync(file, 0o755);
  }
  const password = randomBytes(18).toString("base64url");
  const uid = "1000";
  const set: BootstrapStandIns["set"] = (name, value) => {
    writeFileSync(join(dir, name), value);
  };
  set("sudo.mode", "password");
  set("sudo.uid", uid);
  set("sudo.password", password);
  set("id.uid", uid);
  set("visudo.file", "0");
  set("visudo.whole", "0");
  const hostKeyTypes: BootstrapStandIns["hostKeyTypes"] = (
    names,
    exit = 0,
    version = VERSION_OF_10_6P2,
  ) => {
    writeFileSync(join(dir, "ssh.keys"), names.map((name) => `${name}\n`).join(""));
    writeFileSync(join(dir, "ssh.exit"), String(exit));
    writeFileSync(join(dir, "ssh.version"), version === "" ? "" : `${version}\n`);
  };
  hostKeyTypes(KEY_TYPES_OF_10_6P2);
  return {
    dir,
    home,
    sudoersDir,
    command: standInCommand(BOOTSTRAP_REMOTE_COMMAND, dir),
    password,
    uid,
    set,
    hostKeyTypes,
    log: () => {
      const file = join(dir, "log");
      if (!existsSync(file)) return [];
      const text = readFileSync(file, "utf8");
      return text === "" ? [] : text.replace(/\n$/, "").split("\n");
    },
    dispose: () => {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

/** The command run as sshd would hand it to `/bin/sh`, in an environment of `HOME` and the `PATH` `/nonexistent` alone. */
export function runBootstrapScript(
  command: string,
  home: string,
  stdin: Buffer,
  startup?: string,
  { deadlineMs = SCRIPT_DEADLINE_MS }: { deadlineMs?: number } = {},
): Promise<{ stdout: string; stderr: string; code: number | null }> {
  return new Promise((resolve, reject) => {
    const child = spawn("/bin/sh", ["-c", (startup ?? "") + command], {
      env: { HOME: home, PATH: "/nonexistent" },
      stdio: "pipe",
      detached: true,
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let late = false;
    const deadline = setTimeout(() => {
      late = true;
      try {
        process.kill(-(child.pid as number), "SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
    }, deadlineMs);
    child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    child.on("error", (err) => {
      clearTimeout(deadline);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(deadline);
      if (late) {
        reject(new Error(`the bootstrap script ran past ${String(deadlineMs)} ms`));
        return;
      }
      resolve({
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
        code,
      });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(stdin);
  });
}
