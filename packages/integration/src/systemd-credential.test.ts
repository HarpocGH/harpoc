import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  AuditEventType,
  ErrorCode,
  SESSION_FILE_NAME,
  VAULT_DB_NAME,
  VaultState,
} from "@harpoc/shared";
import { expectAbsent, getPkgRoot } from "@harpoc/test-utils";
import { copyBuiltTree } from "./helpers/built-tree.js";
import { assertTierAvailable } from "./helpers/platform-tiers.js";
import {
  asksPassword,
  commandWords,
  README_PATH,
  restoreBlock,
  runsUnlockKeyEnroll,
  unlockKeyBlock,
} from "./helpers/readme-block.js";
import { CLI_ENTRY, freePort, runAs, runCliAs, runCommand } from "./helpers/spawn-cli.js";

/**
 * The reference sealer on a real systemd (design M1 — the host-mode
 * round trip): a credential encrypted with `systemd-creds encrypt --with-key=host` and
 * handed to a transient unit through `LoadCredentialEncrypted=` reaches the unit's
 * `$CREDENTIALS_DIRECTORY` as the bytes that were sealed, readable by the unit's user;
 * and the built CLI under such a unit, as the vault user, unlocks from it with
 * `server start --unlock-credential` — the one row that hands the CLI's credential reader
 * a file systemd itself wrote (the fake directory of `unlock-key.test.ts` holds a file the
 * suite wrote). `${CREDENTIALS_DIRECTORY}` in a command is expanded by the service manager
 * (systemd-run(1), systemd.exec(5) § Credentials): no shell runs in any unit.
 *
 * Linux with systemd as PID 1 only (`/run/systemd/system`, sd_booted(3)), `systemd-creds`
 * of systemd 254 or later (systemd-run's command expansion), passwordless `sudo -n` and
 * the vault user of the `two-uid` tier; where the `systemd-creds` tier of
 * HARPOC_REQUIRE_PLATFORM_TESTS is required (the ubuntu legs) a missing prerequisite fails
 * instead of skipping. The dev container has no PID 1 systemd and skips.
 */

const VAULT_USER = process.env["HARPOC_TWO_UID_VAULT_USER"];
const PASSWORD = "systemd-creds-master-pw-1";
const ARGON2_TIMEOUT_MS = 110_000;
const MIN_SYSTEMD = 254;
const UNIT = resolve(
  getPkgRoot(import.meta.url),
  "..",
  "..",
  "deploy",
  "systemd",
  "harpoc.service",
);

/**
 * The [Service] directives of deploy/systemd/harpoc.service the transient unit takes over,
 * so the daemon runs under the unit's own sandbox. Left out: what the test sets itself (the
 * user, the command, the credential), what a transient unit does not need
 * (the restart policy, the type it sets), and what the runner's layout forbids — the
 * checkout lives under /home (ProtectHome=) and the vault directory under /tmp (PrivateTmp=),
 * which the test makes writable in place of the unit's StateDirectory= and ReadWritePaths=.
 */
const NOT_TAKEN_OVER = new Set([
  "Type",
  "User",
  "Group",
  "LoadCredentialEncrypted",
  "ExecStart",
  "StateDirectory",
  "StateDirectoryMode",
  "ReadWritePaths",
  "Restart",
  "RestartSec",
  "ProtectHome",
  "PrivateTmp",
]);

function unitSandbox(): string[] {
  const lines = readFileSync(UNIT, "utf8").split("\n");
  const service = lines.slice(lines.indexOf("[Service]") + 1, lines.indexOf("[Install]"));
  return service
    .filter((l) => /^[A-Za-z]+=/.test(l) && !NOT_TAKEN_OVER.has(l.slice(0, l.indexOf("="))))
    .map((l) => `--property=${l}`);
}

function unitProperties(keys: readonly string[]): string[] {
  const lines = readFileSync(UNIT, "utf8").split("\n");
  const service = lines.slice(lines.indexOf("[Service]") + 1, lines.indexOf("[Install]"));
  return service
    .filter((l) => /^[A-Za-z]+=/.test(l) && keys.includes(l.slice(0, l.indexOf("="))))
    .map((l) => `--property=${l}`);
}

function unitBackupDir(): string {
  const execStart = readFileSync(UNIT, "utf8")
    .split("\n")
    .find((l) => l.startsWith("ExecStart="));
  const dir = / --backup-dir (\S+)/.exec(execStart ?? "")?.[1];
  if (dir === undefined) throw new Error(`${UNIT}: ExecStart= names no --backup-dir`);
  return dir;
}

interface AuditRow {
  event_type: string;
  detail: Record<string, unknown> | null;
}

async function systemdMissing(minimum: number): Promise<string | undefined> {
  if (!existsSync("/run/systemd/system")) {
    return "systemd is not PID 1 (no /run/systemd/system)";
  }
  const version = await runCommand("systemd-creds", ["--version"]);
  const major = Number(/^systemd (\d+)/.exec(version.stdout)?.[1]);
  if (version.code !== 0 || !(major >= minimum)) {
    return `systemd-creds --version: exit ${String(version.code)}, "${version.stdout.split("\n")[0] ?? ""}" (systemd ${String(minimum)} or later needed)`;
  }
  const sudo = await runCommand("sudo", ["-n", "true"]);
  if (sudo.code !== 0) return `sudo -n true: ${sudo.stderr.trim()}`;
  return undefined;
}

async function journalOf(unit: string): Promise<string> {
  return (await runAs("root", ["journalctl", "--no-pager", "-o", "cat", "-u", unit])).stdout;
}

async function awaitUnlocked(unit: string, port: number): Promise<void> {
  const deadline = Date.now() + 30_000;
  for (;;) {
    const res = await fetch(`http://127.0.0.1:${String(port)}/api/v1/health`, {
      signal: AbortSignal.timeout(2_000),
    }).catch(() => undefined);
    const state = res?.ok
      ? ((await res.json()) as { data: { state: string } }).data.state
      : undefined;
    if (state === VaultState.UNLOCKED) return;
    if (Date.now() > deadline) {
      const journal = await journalOf(unit);
      throw new Error(`${unit} did not serve an unlocked vault within 30 s:\n${journal}`);
    }
    await new Promise<void>((done) => setTimeout(done, 250));
  }
}

describe.skipIf(process.platform !== "linux")(
  "the systemd credential on a real systemd (Linux only: systemd-creds, systemd-run, sudo -n)",
  () => {
    let available = false;
    let vault = "";
    let root = "";
    let vaultDir: string | undefined;
    let unit: string | undefined;

    const asRoot = (argv: string[]) => runAs("root", argv);
    const asVault = (args: string[], opts: { stdin?: string; timeoutMs?: number } = {}) =>
      runCliAs(vault, args, { vaultDir: vaultDir as string, ...opts });

    /** `argv` in a transient service as `user` with one encrypted credential, waited for. */
    function runInUnit(credential: string, argv: string[]) {
      return asRoot([
        "systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--property=Type=exec",
        `--uid=${vault}`,
        `--property=LoadCredentialEncrypted=${credential}`,
        "--",
        ...argv,
      ]);
    }

    async function seal(name: string, plain: string, sealed: string): Promise<void> {
      const encrypted = await asRoot([
        "systemd-creds",
        "encrypt",
        `--name=${name}`,
        "--with-key=host",
        "--",
        plain,
        sealed,
      ]);
      expect(encrypted.code, encrypted.stderr).toBe(0);
    }

    beforeAll(async () => {
      let probeError: unknown;
      try {
        const missing = await systemdMissing(MIN_SYSTEMD);
        if (missing !== undefined) throw new Error(missing);
        if (VAULT_USER === undefined) throw new Error("HARPOC_TWO_UID_VAULT_USER is not set");
        const probe = await runAs(VAULT_USER, [process.execPath, CLI_ENTRY, "--version"]);
        if (probe.code !== 0) {
          throw new Error(
            `sudo -n -u ${VAULT_USER} cannot run the built CLI: ${probe.stderr.trim()}`,
          );
        }
        available = true;
      } catch (err) {
        probeError = err;
      }
      assertTierAvailable("systemd-creds", available, probeError);
      if (!available) return;
      vault = VAULT_USER as string;
      root = mkdtempSync(join(tmpdir(), "harpoc-sdc-"));
    }, 60_000);

    afterAll(async () => {
      if (!available) return;
      try {
        if (unit !== undefined) {
          const active = await asRoot(["systemctl", "is-active", "--quiet", `${unit}.service`]);
          if (active.code === 0) {
            const stopped = await asRoot(["systemctl", "stop", `${unit}.service`]);
            expect(stopped.code, stopped.stderr).toBe(0);
          }
        }
      } finally {
        if (vaultDir !== undefined) {
          const leftover = await runAs(vault, ["pkill", "-KILL", "-u", vault, "-f", vaultDir]);
          const removed = await runAs(vault, ["rm", "-rf", "--", vaultDir]);
          expect(leftover.code, "a process of the vault user outlived the suite").toBe(1);
          expect(removed.code, removed.stderr).toBe(0);
        }
        rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    });

    it("a host-key credential reaches the unit's $CREDENTIALS_DIRECTORY as the sealed bytes, readable by the unit's user and by no other", async (ctx) => {
      if (!available) return ctx.skip();
      const id = `harpoc-ci-${randomBytes(4).toString("hex")}`;
      const plain = join(root, "plain.bin");
      const sealed = join(root, `${id}.cred`);
      const bytes = randomBytes(32);
      writeFileSync(plain, bytes, { mode: 0o400 });
      chmodSync(plain, 0o400);
      await seal(id, plain, sealed);

      const digest = await runInUnit(`${id}:${sealed}`, [
        "/usr/bin/sha256sum",
        "--",
        `\${CREDENTIALS_DIRECTORY}/${id}`,
      ]);
      expect(digest.code, digest.stderr).toBe(0);
      const sum = createHash("sha256").update(bytes).digest("hex");
      expect(digest.stdout.split(" ")[0] === sum).toBe(true);

      const stat = await runInUnit(`${id}:${sealed}`, [
        "/usr/bin/stat",
        "-L",
        "--",
        `\${CREDENTIALS_DIRECTORY}/${id}`,
      ]);
      expect(stat.code, stat.stderr).toBe(0);
      const access = /Access: \(0(\d{3})\/[^)]*\)\s+Uid: \(\s*(\d+)\//.exec(stat.stdout);
      expect(access, stat.stdout).not.toBeNull();
      const mode = parseInt(access?.[1] ?? "777", 8);
      console.log(
        `[systemd-creds] the credential file systemd hands the unit: mode ${(access?.[1] ?? "?").padStart(4, "0")}, uid ${access?.[2] ?? "?"}`,
      );
      expect(mode & 0o007).toBe(0);
      expect(mode & 0o222).toBe(0);
    }, 60_000);

    it("the built CLI under a transient unit with the unit's sandbox, as the vault user, unlocks from the sealed unlock key with no person in the memory session: health unlocked, no session file, the vault.unlock row method credential, SIGTERM through systemctl stop", async (ctx) => {
      if (!available) return ctx.skip();
      const made = await runAs(vault, ["mktemp", "-d", join(tmpdir(), "harpoc-sdc-vault-XXXXXX")]);
      expect(made.code, made.stderr).toBe(0);
      vaultDir = made.stdout.trim();
      const init = await asVault(["init"], {
        stdin: `${PASSWORD}\n${PASSWORD}\n`,
        timeoutMs: ARGON2_TIMEOUT_MS,
      });
      expect(init.code, init.stderr).toBe(0);
      const keyFile = join(vaultDir, "unlock.key");
      const enrolled = await asVault(["unlock-key", "enroll", "--out", keyFile], {
        stdin: `${PASSWORD}\n`,
        timeoutMs: ARGON2_TIMEOUT_MS,
      });
      expect(enrolled.code, enrolled.stderr).toBe(0);
      const locked = await asVault(["lock"]);
      expect(locked.code, locked.stderr).toBe(0);
      // The recipe's encrypt line (deploy/linux/enroll-unlock-key.sh) with --with-key=host and
      // a scratch path: the recipe's own paths are the host's /etc/credstore.encrypted.
      const sealed = join(root, "harpoc-unlock.cred");
      await seal("harpoc-unlock", keyFile, sealed);

      const port = await freePort();
      unit = `harpoc-sdc-${randomBytes(4).toString("hex")}`;
      const started = await asRoot([
        "systemd-run",
        "--quiet",
        `--unit=${unit}`,
        "--collect",
        "--property=Type=exec",
        `--uid=${vault}`,
        `--property=LoadCredentialEncrypted=harpoc-unlock:${sealed}`,
        ...unitSandbox(),
        `--property=ReadWritePaths=${vaultDir}`,
        "--",
        process.execPath,
        CLI_ENTRY,
        "--vault-dir",
        vaultDir,
        "server",
        "start",
        "--rest",
        "--session",
        "memory",
        "--port",
        String(port),
        "--unlock-credential",
        "harpoc-unlock",
      ]);
      expect(started.code, started.stderr).toBe(0);

      await awaitUnlocked(`${unit}.service`, port);

      // The memory session writes no session file: the vault directory holds none while the
      // daemon serves, and the administrator unlocks for their own reads below.
      const session = await runAs(vault, [
        "/usr/bin/test",
        "-e",
        join(vaultDir, SESSION_FILE_NAME),
      ]);
      expect(session.code).toBe(1);
      const unlocked = await asVault(["unlock"], {
        stdin: `${PASSWORD}\n`,
        timeoutMs: ARGON2_TIMEOUT_MS,
      });
      expect(unlocked.code, unlocked.stderr).toBe(0);

      const audit = await asVault(["audit", "--event", AuditEventType.VAULT_UNLOCK, "--json"]);
      expect(audit.code, audit.stderr).toBe(0);
      const rows = (JSON.parse(audit.stdout) as AuditRow[]).filter(
        (r) => r.detail?.["method"] === "credential",
      );
      expect(rows, "the vault.unlock rows by credential, one a start of the unit").toHaveLength(1);

      const stopped = await asRoot(["systemctl", "stop", `${unit}.service`]);
      expect(stopped.code, stopped.stderr).toBe(0);
      const stops = await asVault(["audit", "--event", AuditEventType.SERVER_STOP, "--json"]);
      expect(stops.code, stops.stderr).toBe(0);
      expect((JSON.parse(stops.stdout) as AuditRow[])[0]?.detail).toMatchObject({
        transport: "rest",
        trigger: "SIGTERM",
      });
    }, 420_000);

    it("systemd creates the directory the unit's --backup-dir names from the unit's own StateDirectory= and StateDirectoryMode=: 0700, the vault user's", async (ctx) => {
      if (!available) return ctx.skip();
      const dir = unitBackupDir();
      const parent = await asRoot(["stat", "-c", "%a %U", dirname(dir)]);
      expect(parent.code, parent.stderr).toBe(0);
      expect(parent.stdout.trim()).toBe(`700 ${vault}`);
      const before = await asRoot(["test", "-e", dir]);
      expect(before.code, `${dir} exists before the unit runs`).toBe(1);
      try {
        const ran = await asRoot([
          "systemd-run",
          "--quiet",
          "--wait",
          "--pipe",
          "--collect",
          "--property=Type=exec",
          `--uid=${vault}`,
          ...unitProperties(["StateDirectory", "StateDirectoryMode"]),
          "--",
          "/usr/bin/test",
          "-d",
          dir,
        ]);
        expect(ran.code, ran.stderr).toBe(0);
        const made = await asRoot(["stat", "-c", "%a %U", dir]);
        expect(made.code, made.stderr).toBe(0);
        expect(made.stdout.trim()).toBe(`700 ${vault}`);
      } finally {
        const left = await asRoot(["test", "-e", dir]);
        if (left.code === 0) {
          const removed = await asRoot(["rmdir", "--", dir]);
          expect(removed.code, removed.stderr).toBe(0);
        }
      }
    }, 60_000);
  },
);

/**
 * The README's own unlock-key block (repo/README.md, "The unlock key."), read from the file and
 * run line by line on a real systemd: it enrols the unlock key, seals it into the host's
 * credential store, installs and starts deploy/systemd/harpoc.service and ends the
 * administrator's session with `lock`. The README's Linux restore block (its "Restore.") follows
 * it the same way, on that unit and a copy the unit took. The first installs a system unit, writes
 * /etc/credstore.encrypted/harpoc-unlock.cred and enrols the key of the vault at /var/lib/harpoc,
 * so both run only where HARPOC_RUN_README_UNLOCK_KEY_BLOCK=1 asks for them — ci.yml's Linux test
 * step alone, on an ephemeral runner — and are skipped elsewhere, whatever
 * HARPOC_REQUIRE_PLATFORM_TESTS requires. Asked for, they fail on a missing prerequisite, naming
 * it — node under a directory the unit's ProtectHome= hides among them —, and refuse a host whose
 * /var/lib/harpoc is not empty, that has a unit named harpoc, the credential file or an entry at
 * either link they make, or whose 127.0.0.1:3000 does not refuse a connection. Whatever happened,
 * they undo what they made.
 */
const README_BLOCK_OPT_IN = "HARPOC_RUN_README_UNLOCK_KEY_BLOCK";
const RECIPE_USER = "harpoc";
const RECIPE_VAULT = "/var/lib/harpoc";
const RECIPE_RUNTIME = "/run/harpoc";
const RECIPE_UNIT = "harpoc.service";
const RECIPE_UNIT_FILE = "/etc/systemd/system/harpoc.service";
const RECIPE_CREDSTORE = "/etc/credstore.encrypted";
const RECIPE_CREDENTIAL = "/etc/credstore.encrypted/harpoc-unlock.cred";
const RECIPE_CLI = "/usr/local/bin/harpoc";
/**
 * The host key systemd-creds makes at its first seal where none stands. The row removes it where
 * it stood absent at the row's start, so a credential another process seals with it during the
 * row's minutes decrypts no more: a bound the opt-in accepts.
 */
const SYSTEMD_HOST_KEY = "/var/lib/systemd/credential.secret";
const RECIPE_SYSTEMD = 250;
/** server start's default REST port: the unit's ExecStart= names none. */
const RECIPE_PORT = 3000;
/** Hidden from the unit by its ProtectHome=: no node it runs may lie under them. */
const PROTECTED_HOMES = ["/home", "/root", "/run/user"];
/**
 * The build's node, whose ABI the build's native modules carry: /usr/local/sbin leads systemd's
 * default PATH for a service, which the unit does not set (harpoc.service's comment), and Debian's
 * sudoers secure_path, ahead of a node the host keeps in /usr/local/bin.
 */
const UNIT_NODE = "/usr/local/sbin/node";
/** The administrator's PATH, which sudo keeps where sudoers sets no secure_path. */
const ADMIN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const COPY_NAME = /^harpoc-\d{8}T\d{6}Z\.db$/;
const REPO_ROOT = resolve(getPkgRoot(import.meta.url), "..", "..");

describe.skipIf(process.platform !== "linux" || process.env[README_BLOCK_OPT_IN] !== "1")(
  `the README's unlock-key block, then its Linux restore block, run from the file on a real systemd (Linux only; opt-in through ${README_BLOCK_OPT_IN}=1, which ci.yml's Linux test step alone sets: the first installs a system unit and enrols the key of the vault at ${RECIPE_VAULT})`,
  () => {
    let owned = false;
    let credstoreMade = false;
    let hostKeyMade = false;
    let parent: string | undefined;
    let cliLinked = false;
    let nodeLinked = false;
    let vaultMade = false;
    let tree = "";
    let unlockKeyBlockRan = false;

    const asRoot = (argv: string[], timeoutMs?: number) => runAs("root", argv, { timeoutMs });
    const present = async (path: string) =>
      (await asRoot(["stat", "-c", "%F", "--", path])).code === 0;
    const underHome = (path: string) =>
      PROTECTED_HOMES.some((home) => path === home || path.startsWith(`${home}/`));

    /** How 127.0.0.1:`port` answers a TCP connection, within 2 s. */
    const loopbackAnswer = (port: number) =>
      new Promise<"accepted" | "refused" | "no answer">((done) => {
        const socket = createConnection({ host: "127.0.0.1", port });
        const settle = (answer: "accepted" | "refused" | "no answer") => {
          clearTimeout(timer);
          socket.destroy();
          done(answer);
        };
        const timer = setTimeout(() => settle("no answer"), 2_000);
        socket.once("connect", () => settle("accepted"));
        socket.once("error", () => settle("refused"));
      });

    const administer = ([command, ...args]: readonly [string, ...string[]], stdin?: string) =>
      runCommand(command, args, {
        cwd: tree,
        env: { ...process.env, PATH: ADMIN_PATH },
        stdin,
        timeoutMs: ARGON2_TIMEOUT_MS,
      });

    /**
     * "As written" admits two provisions: the master password on stdin for a line that asks for
     * it, and the word harpoc resolved to the built CLI, the link the first row makes, on the
     * administrator's PATH. Each line runs as its own command, no shell: commandWords splits it at
     * its spaces and single quotes and refuses a line a shell would read otherwise.
     */
    async function runBlock(block: readonly string[]): Promise<void> {
      for (const line of block) {
        const words = commandWords(line);
        const asks = asksPassword(words);
        const ran = await administer(words, asks ? `${PASSWORD}\n` : undefined);
        if (asks) {
          expectAbsent(ran.stdout, PASSWORD, `the standard output of ${line}`);
          expectAbsent(ran.stderr, PASSWORD, `the standard error of ${line}`);
        }
        expect(ran.code, `${line}\n${ran.stderr}`).toBe(0);
        console.log(`[readme-block] exit 0: ${line}`);
      }
    }

    /**
     * What lock does, seen after a block's last line, whatever that line was: the administrator's
     * session file is gone, and a command that needs the session is refused.
     */
    async function expectSealed(): Promise<void> {
      const session = await runAs(RECIPE_USER, [
        "/usr/bin/test",
        "-e",
        join(RECIPE_VAULT, SESSION_FILE_NAME),
      ]);
      expect(session.code, "the administrator's session file outlived the block").toBe(1);
      const status = await runCliAs(RECIPE_USER, ["unlock-key", "status", "--json"], {
        vaultDir: RECIPE_VAULT,
      });
      expect(status.code, status.stderr).toBe(1);
      expect((JSON.parse(status.stderr) as { error?: unknown }).error).toBe(ErrorCode.VAULT_LOCKED);
      console.log("[readme-block] sealed: no session file, unlock-key status VAULT_LOCKED");
    }

    /** The administrator's own unlock: a trail's read needs a session, and a block seals it. */
    async function openSession(): Promise<void> {
      const unlocked = await runCliAs(RECIPE_USER, ["unlock"], {
        vaultDir: RECIPE_VAULT,
        stdin: `${PASSWORD}\n`,
        timeoutMs: ARGON2_TIMEOUT_MS,
      });
      expectAbsent(unlocked.stdout, PASSWORD, "unlock's standard output");
      expectAbsent(unlocked.stderr, PASSWORD, "unlock's standard error");
      expect(unlocked.code, unlocked.stderr).toBe(0);
    }

    async function trail(event: AuditEventType): Promise<AuditRow[]> {
      const audit = await runCliAs(RECIPE_USER, ["audit", "--event", event, "--json"], {
        vaultDir: RECIPE_VAULT,
      });
      expect(audit.code, audit.stderr).toBe(0);
      return JSON.parse(audit.stdout) as AuditRow[];
    }

    const unlocksByCredential = async () =>
      (await trail(AuditEventType.VAULT_UNLOCK)).filter(
        (r) => r.detail?.["method"] === "credential",
      );

    async function awaitScheduledCopy(dir: string): Promise<string> {
      const deadline = Date.now() + 30_000;
      for (;;) {
        const listed = await asRoot(["ls", "-1A", "--", dir]);
        const names = listed.stdout.split("\n").filter((name) => name !== "");
        const [name] = names;
        if (names.length === 1 && name !== undefined && COPY_NAME.test(name)) return name;
        if (Date.now() > deadline) {
          throw new Error(
            `${RECIPE_UNIT} left no copy alone in ${dir} within 30 s: ${JSON.stringify(names)} ${listed.stderr}\n${await journalOf(RECIPE_UNIT)}`,
          );
        }
        await new Promise<void>((done) => setTimeout(done, 250));
      }
    }

    /** What keeps the row off this host, or undefined; it changes nothing. */
    async function hostRefusal(): Promise<string | undefined> {
      const missing = await systemdMissing(RECIPE_SYSTEMD);
      if (missing !== undefined) return missing;
      for (const node of [process.execPath, realpathSync(process.execPath)]) {
        if (underHome(node)) {
          return `node lies at ${node}, under ${PROTECTED_HOMES.join(", ")}, which the unit's ProtectHome= hides`;
        }
      }
      const user = await runCommand("id", ["-u", RECIPE_USER]);
      if (user.code !== 0) {
        return `there is no user ${RECIPE_USER} (deploy/linux/install-two-identity.sh)`;
      }
      const layout = await asRoot(["stat", "-c", "%a %U", "--", RECIPE_VAULT]);
      if (layout.stdout.trim() !== `700 ${RECIPE_USER}`) {
        return `${RECIPE_VAULT} is not the 0700 directory of ${RECIPE_USER} (deploy/linux/install-two-identity.sh)`;
      }
      if (!(await present(RECIPE_RUNTIME))) {
        return `${RECIPE_RUNTIME} does not exist (deploy/linux/install-two-identity.sh)`;
      }
      const held = await asRoot(["find", RECIPE_VAULT, "-mindepth", "1", "-maxdepth", "1"]);
      if (held.code !== 0 || held.stdout !== "") {
        return `${RECIPE_VAULT} is not empty, and the row enrols no vault it did not make`;
      }
      const unit = await asRoot(["systemctl", "cat", "--", RECIPE_UNIT]);
      if (unit.code === 0 || (await present(RECIPE_UNIT_FILE))) {
        return `a unit named ${RECIPE_UNIT} is installed`;
      }
      for (const path of [RECIPE_CREDENTIAL, RECIPE_CLI, UNIT_NODE]) {
        if (await present(path)) return `${path} exists, and the row would replace it`;
      }
      const port = await loopbackAnswer(RECIPE_PORT);
      if (port !== "refused") {
        return `127.0.0.1:${String(RECIPE_PORT)}, the unit's REST port, ${port === "accepted" ? "accepts a connection" : "gives no answer within 2 s"}, and the unit would not bind it`;
      }
      return undefined;
    }

    beforeAll(async () => {
      let refusal: string | undefined;
      try {
        refusal = await hostRefusal();
      } catch (err) {
        refusal = `its probe failed: ${String(err)}`;
      }
      if (refusal !== undefined) {
        throw new Error(
          `${README_BLOCK_OPT_IN}=1 asks for the README's unlock-key and restore blocks, but ${refusal}`,
        );
      }
      credstoreMade = !(await present(RECIPE_CREDSTORE));
      hostKeyMade = !(await present(SYSTEMD_HOST_KEY));
      owned = true;
    }, 60_000);

    afterAll(async () => {
      if (!owned) return;
      const failed: string[] = [];
      const undo = async (argv: string[], exit = 0): Promise<void> => {
        const ran = await asRoot(argv, 120_000);
        if (ran.code !== exit) {
          failed.push(`${argv.join(" ")}: exit ${String(ran.code)} ${ran.stderr.trim()}`);
        }
      };
      if (await present(RECIPE_UNIT_FILE)) {
        await undo(["systemctl", "disable", "--now", "--", RECIPE_UNIT]);
        await undo(["rm", "-f", "--", RECIPE_UNIT_FILE]);
        await undo(["systemctl", "daemon-reload"]);
      }
      if ((await asRoot(["systemctl", "is-failed", "--quiet", "--", RECIPE_UNIT])).code === 0) {
        await undo(["systemctl", "reset-failed", "--", RECIPE_UNIT]);
      }
      await undo(["rm", "-f", "--", RECIPE_CREDENTIAL, `${RECIPE_CREDENTIAL}.new`]);
      if (credstoreMade && (await present(RECIPE_CREDSTORE))) {
        await undo(["rmdir", "--", RECIPE_CREDSTORE]);
      }
      if (hostKeyMade) await undo(["rm", "-f", "--", SYSTEMD_HOST_KEY]);
      if (cliLinked) await undo(["rm", "-f", "--", RECIPE_CLI]);
      if (nodeLinked) await undo(["rm", "-f", "--", UNIT_NODE]);
      if (vaultMade) {
        // Exit 1: no process of the vault user that names the vault outlived the block.
        await undo(["pkill", "-KILL", "-u", RECIPE_USER, "-f", RECIPE_VAULT], 1);
        await undo(["find", RECIPE_VAULT, "-mindepth", "1", "-delete"]);
      }
      if (parent !== undefined) await undo(["rm", "-rf", "--", parent]);
      expect(failed).toEqual([]);
    }, 300_000);

    it("repo/README.md's block, each line run as written as its own command — the password on stdin for the enrol line, harpoc the built CLI linked as /usr/local/bin/harpoc — exits 0 line by line and leaves the administrator's session sealed (no session file, unlock-key status refused VAULT_LOCKED) and the unit serving the vault unlocked from its credential", async () => {
      const block = unlockKeyBlock(readFileSync(README_PATH, "utf8"));

      // What the block takes as given, set up here and undone in afterAll: the built tree
      // outside /home (the unit's ProtectHome=), the CLI linked as /usr/local/bin/harpoc, the
      // build's node on the unit's PATH, a vault initialised at /var/lib/harpoc.
      const made = await asRoot(["mktemp", "-d", "/opt/harpoc-readme-XXXXXX"]);
      expect(made.code, made.stderr).toBe(0);
      parent = made.stdout.trim();
      const { uid, gid } = userInfo();
      for (const argv of [
        ["chown", `${String(uid)}:${String(gid)}`, "--", parent],
        ["chmod", "0755", "--", parent],
      ]) {
        const ran = await asRoot(argv);
        expect(ran.code, ran.stderr).toBe(0);
      }
      tree = join(parent, "harpoc");
      await copyBuiltTree(REPO_ROOT, tree);
      const cli = await asRoot([
        "ln",
        "-s",
        "--",
        join(tree, "packages", "cli", "dist", "index.js"),
        RECIPE_CLI,
      ]);
      expect(cli.code, cli.stderr).toBe(0);
      cliLinked = true;
      const node = await asRoot(["ln", "-s", "--", process.execPath, UNIT_NODE]);
      expect(node.code, node.stderr).toBe(0);
      nodeLinked = true;

      vaultMade = true;
      const init = await administer(
        [
          "sudo",
          "-n",
          "-u",
          RECIPE_USER,
          "--",
          "env",
          "HARPOC_SESSION_KEYSTORE=off",
          "harpoc",
          "--vault-dir",
          RECIPE_VAULT,
          "init",
        ],
        `${PASSWORD}\n${PASSWORD}\n`,
      );
      expectAbsent(init.stdout, PASSWORD, "init's standard output");
      expectAbsent(init.stderr, PASSWORD, "init's standard error");
      expect(init.code, init.stderr).toBe(0);

      await runBlock(block);
      await expectSealed();

      // The administrator's lock leaves the unit the block enabled and started serving, unlocked
      // from its credential with no person: on the port nothing held before the row, the trail
      // naming the credential, the unit enabled, so it comes back after a reboot.
      await awaitUnlocked(RECIPE_UNIT, RECIPE_PORT);

      await openSession();
      expect(
        await unlocksByCredential(),
        "the vault.unlock rows by credential, one a start of the unit",
      ).toHaveLength(1);

      const enabled = await asRoot(["systemctl", "is-enabled", "--", RECIPE_UNIT]);
      expect(enabled.code, `systemctl is-enabled ${RECIPE_UNIT}: ${enabled.stdout.trim()}`).toBe(0);
      console.log(
        `[readme-block] ${RECIPE_UNIT} enabled and serving the vault unlocked from its credential`,
      );
      unlockKeyBlockRan = true;
    }, 420_000);

    it("repo/README.md's Linux restore block, each line run as written as its own command — the password on stdin for the unlock and the enrol line, the copy the unit took by its schedule put at the name the block gives as its example — exits 0 line by line and leaves the administrator's session sealed (no session file, unlock-key status refused VAULT_LOCKED) and the unit serving the restored vault unlocked from the new credential", async () => {
      expect(unlockKeyBlockRan, "the unlock-key block's row left its unit serving").toBe(true);
      const block = restoreBlock(readFileSync(README_PATH, "utf8"));
      const backups = unitBackupDir();
      const examples = block
        .flatMap((line) => commandWords(line))
        .filter((word) => dirname(word) === backups);
      expect(examples, `the block's one word for a copy in ${backups}`).toHaveLength(1);
      const taken = await awaitScheduledCopy(backups);
      const placed = await asRoot(["mv", "--", join(backups, taken), examples[0] as string]);
      expect(placed.code, placed.stderr).toBe(0);
      const locked = await runCliAs(RECIPE_USER, ["lock"], { vaultDir: RECIPE_VAULT });
      expect(locked.code, locked.stderr).toBe(0);

      // The enrolment opens a session of its own: what the block's unlock line did shows before it.
      const enrol = block.findIndex((line) => runsUnlockKeyEnroll(commandWords(line)));
      await runBlock(block.slice(0, enrol));
      expect(
        await present(join(RECIPE_VAULT, SESSION_FILE_NAME)),
        "the administrator's session before the enrol line",
      ).toBe(true);
      await runBlock(block.slice(enrol));
      await expectSealed();
      await awaitUnlocked(RECIPE_UNIT, RECIPE_PORT);

      await openSession();
      expect(
        await trail(AuditEventType.SERVER_STOP),
        "the server.stop rows: the block's first line wrote one, into the replaced database",
      ).toHaveLength(0);
      expect(
        await unlocksByCredential(),
        "the vault.unlock rows by credential: the start the copy was taken in, and the start after the restore",
      ).toHaveLength(2);
      expect(
        await present(join(RECIPE_VAULT, "replaced", VAULT_DB_NAME)),
        "the replaced database, kept by the block's mv line",
      ).toBe(true);
      console.log(
        `[readme-block] ${RECIPE_UNIT} serving the restored vault unlocked from its new credential`,
      );
    }, 420_000);
  },
);
