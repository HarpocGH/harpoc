import { execFile, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { delimiter, join } from "node:path";
import { promisify } from "node:util";
import type { RenderEntry, UseSecretAction } from "@harpoc/shared";
import { ErrorCode, PrincipalType, SecretStatus, VaultError } from "@harpoc/shared";
import { expectVaultError, gitEnv } from "@harpoc/test-utils";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { makeApiKey, registerAgents, secretUseRows } from "../__fixtures__/engine-seams.js";
import { RESULT } from "../__fixtures__/render-suite.js";
import { VaultEngine } from "../vault-engine.js";
import { withProcessEnv } from "./__fixtures__/git-suite.js";
import { resolveNativeSshClient } from "./__fixtures__/native-ssh-client.js";
import type {
  OpensshKeyPair,
  OpensshServer,
  OpensshServerOptions,
} from "./__fixtures__/openssh-server.js";
import {
  loggedConnections,
  opensshKeyPair,
  opensshPqDir,
  pinnedClientVersion,
  startOpensshServer,
} from "./__fixtures__/openssh-server.js";
import { tierRequired } from "./__fixtures__/platform-tier.js";
import { PQ_KEX } from "./__fixtures__/ssh-kex.js";
import { hostAddress, startSftpSshServer } from "./__fixtures__/ssh2-sftp-server.js";
import { resolveSupportedGit } from "./__fixtures__/supported-git.js";
import { renderEntryDigest } from "./render-entry-digest.js";
import { AgentSocketServer } from "./ssh-agent/agent-socket-server.js";
import { buildSshEnv, sshHardeningArgs, writeIdentityFile, writeKnownHosts } from "./ssh-common.js";
import { sshKeyFingerprint } from "./ssh-common-keys.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const HYBRID = "ssh-mldsa44-ed25519";
const LOOPBACK = "127.0.0.1";
const PREFIX = opensshPqDir();
const GIT = resolveSupportedGit();
const HOST = hostAddress();
const SYSTEM_SSH = resolveNativeSshClient("ssh");
const SYSTEM_PATH = process.env["PATH"] ?? "";
const PINNED_PATH = [join(PREFIX ?? "", "bin"), SYSTEM_PATH].join(delimiter);
const AVAILABLE = PREFIX !== null && GIT !== null && HOST !== null;
const SYSTEM_CLIENT_LACKS_THE_TYPE =
  AVAILABLE &&
  SYSTEM_SSH !== null &&
  !execFileSync(SYSTEM_SSH, ["-Q", "key"], { encoding: "utf8", timeout: 10_000 })
    .split("\n")
    .includes(HYBRID);
const PINNED_CLIENT = AVAILABLE ? pinnedClientVersion() : "";
const USER = userInfo().username;
const SLOT = "secret://bot-token";
const CONSUMER = "agent-live";
const ROW_TIMEOUT_MS = 60_000;

type KeyName = "ed25519" | "hybrid";
type Use = "ssh" | "sftp" | "git" | "render";
interface Target {
  host: string;
  port: number;
  user: string;
}
interface Arranged {
  action: UseSecretAction;
  expectServed: (result: unknown) => void;
}

const USES: readonly Use[] = ["ssh", "sftp", "git", "render"];
// [the keys in words, the vault's key, the host's keys, the one of them that is pinned]
const KEYS: readonly (readonly [string, KeyName, readonly KeyName[], KeyName])[] = [
  ["an Ed25519 key", "ed25519", ["ed25519"], "ed25519"],
  ["a hybrid key", "hybrid", ["ed25519"], "ed25519"],
  ["a hybrid key and one pin, a hybrid host key", "hybrid", ["ed25519", "hybrid"], "hybrid"],
];
const KEY_TYPE = { ed25519: "ssh-ed25519", hybrid: HYBRID };
const SHORT_TYPE = { ed25519: "ED25519", hybrid: "MLDSA44-ED25519" };

it("openssh-pq tier: a required leg fails instead of skipping where the pinned OpenSSH, a git the vault takes or a non-loopback address is missing", () => {
  if (!AVAILABLE && tierRequired("openssh-pq")) {
    throw new Error(
      'HARPOC_REQUIRE_PLATFORM_TESTS demands the "openssh-pq" tier but HARPOC_OPENSSH_PQ_DIR names no OpenSSH build, or no supported git or no non-loopback IPv4 address resolves',
    );
  }
});

// Skipped off the one CI leg and the dev container: only there HARPOC_OPENSSH_PQ_DIR names the
// OpenSSH 10.6p2 that the dev container's Dockerfile builds from its pinned source.
describe.skipIf(!AVAILABLE)("the vault against the pinned OpenSSH 10.6p2", () => {
  let dir: string;
  let files: string;
  let engine: VaultEngine;
  let repository: string;
  let tip: string;
  let users: Record<KeyName, OpensshKeyPair>;
  let hosts: Record<KeyName, OpensshKeyPair>;
  let slotValue: string;
  let targets = 0;
  const ids: Record<string, string> = {};
  const servers: { close: () => Promise<unknown> }[] = [];

  beforeAll(async () => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-osq-")));
    files = join(dir, "files");
    mkdirSync(files);
    mkdirSync(join(dir, "vault"));
    users = { ed25519: opensshKeyPair("ed25519"), hybrid: opensshKeyPair(HYBRID) };
    hosts = { ed25519: opensshKeyPair("ed25519"), hybrid: opensshKeyPair(HYBRID) };
    slotValue = randomBytes(18).toString("base64url");

    engine = new VaultEngine({
      dbPath: join(dir, "vault", "vault.db"),
      sessionPath: join(dir, "vault", "session.json"),
    });
    await engine.initVault(randomBytes(12).toString("hex"));
    registerAgents(engine, CONSUMER);
    for (const [name, value] of [
      ["ed25519", users.ed25519.private],
      ["hybrid", users.hybrid.private],
      ["agent-key", users.hybrid.private],
      ["bot-token", slotValue],
      ["password", randomBytes(18).toString("base64url")],
    ] as const) {
      ids[name] = await makeApiKey(engine, name, value);
    }

    repository = join(dir, "repo.git");
    writeFileSync(join(dir, "gitconfig"), "");
    const git = (...args: string[]): string =>
      execFileSync(GIT as string, args, {
        env: gitEnv(join(dir, "gitconfig")),
        encoding: "utf8",
        input: "",
        timeout: 20_000,
      }).trim();
    git("init", "-q", "--bare", repository);
    const tree = git("-C", repository, "hash-object", "-w", "-t", "tree", "--stdin");
    tip = git("-C", repository, "commit-tree", tree, "-m", "one");
    git("-C", repository, "update-ref", "refs/heads/main", tip);
  });

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()));
  });

  afterAll(async () => {
    await engine?.destroy();
    if (dir) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  async function serve(
    options: Partial<OpensshServerOptions> & { hosts: readonly KeyName[]; login: KeyName },
  ): Promise<OpensshServer> {
    const server = await startOpensshServer({
      hostKeys: options.hosts.map((name) => hosts[name].private),
      authorizedKey: users[options.login].public,
      ...(options.kex === undefined ? {} : { kex: options.kex }),
      ...(options.host === undefined ? {} : { host: options.host }),
    });
    servers.push(server);
    return server;
  }

  // An entry refuses the vault host's loopback.
  const addressFor = (use: Use): string => (use === "render" ? (HOST as string) : LOOPBACK);

  const loginOf = (key: KeyName): string =>
    `${SHORT_TYPE[key]} ${sshKeyFingerprint(Buffer.from(users[key].public.split(" ")[1] as string, "base64"))}`;

  /** `use` with `key` at `target`: its policy, its one pin and, for a render, the slot's approval are written here. */
  async function arrange(
    use: Use,
    key: KeyName,
    target: Target,
    pin: string,
    pqKeyExchange: boolean,
  ): Promise<Arranged> {
    const { host, port, user } = target;
    const name = String(++targets);
    const remote = join(files, `remote-${name}`);
    const entry: RenderEntry = {
      name: "app",
      host,
      port,
      user,
      path: remote,
      host_keys: [pin],
      template: `BOT_TOKEN={{${SLOT}}}\n`,
    };
    await engine.setInjectionPolicy(`secret://${key}`, {
      command_allowlist: ["ssh", "sftp", "git"],
      host_allowlist: [host],
      local_dirs: use === "sftp" ? [files] : [],
      pq_key_exchange: pqKeyExchange,
      render: { entries: use === "render" ? [entry] : [], approvals: [] },
    });
    await engine.setConnectionConfig(`secret://${key}`, {
      ssh: { known_hosts: [`[${host}]:${String(port)} ${pin}`] },
    });
    switch (use) {
      case "ssh":
        return {
          action: { type: "ssh", host, port, user, command: "echo served" },
          expectServed: (result) =>
            expect(result).toMatchObject({ exit_code: 0, stdout: "served\n" }),
        };
      case "sftp": {
        const local = join(files, `local-${name}`);
        const content = randomBytes(64);
        writeFileSync(local, content);
        return {
          action: {
            type: "sftp",
            host,
            port,
            user,
            operation: "upload",
            local_path: local,
            remote_path: remote,
          },
          expectServed: (result) => {
            expect(result).toMatchObject({ exit_code: 0 });
            expect(readFileSync(remote).equals(content)).toBe(true);
          },
        };
      }
      case "git":
        return {
          action: {
            type: "git",
            operation: "ls-remote",
            repository: `ssh://${user}@${host}:${String(port)}${repository}`,
          },
          expectServed: (result) =>
            expect(result).toMatchObject({
              exit_code: 0,
              stdout: expect.stringContaining(`${tip}\trefs/heads/main\n`) as unknown,
            }),
        };
      case "render": {
        const approval = {
          key: ids[key] as string,
          entry: entry.name,
          digest: renderEntryDigest(entry),
        };
        await engine.setInjectionPolicy(SLOT, { render: { entries: [], approvals: [approval] } });
        return {
          action: { type: "sftp", operation: "render", entry: entry.name },
          expectServed: (result) => {
            expect(result).toStrictEqual(RESULT);
            expect(readFileSync(remote).equals(Buffer.from(`BOT_TOKEN=${slotValue}\n`))).toBe(true);
          },
        };
      }
    }
  }

  /** A use whose clients are the first on `path`, and the one row it writes on its secret. */
  async function useOnce<T>(
    path: string,
    secret: string,
    action: UseSecretAction,
    settle: (use: () => Promise<unknown>) => Promise<T>,
  ): Promise<{ settled: T; row: ReturnType<typeof secretUseRows>[number] | undefined }> {
    const before = new Set(secretUseRows(engine, ids[secret]).map((row) => row.id));
    const settled = await withProcessEnv({ PATH: path }, () =>
      settle(() => engine.useSecret(`secret://${secret}`, action)),
    );
    const rows = secretUseRows(engine, ids[secret]).filter((row) => !before.has(row.id));
    expect(rows).toHaveLength(1);
    return { settled, row: rows[0] };
  }

  it.each(USES.flatMap((use) => KEYS.map((given) => [use, ...given] as const)))(
    "%s under pq_key_exchange, %s: served, and the server's log names mlkem768x25519-sha256 and both keys",
    async (use, _what, key, hostKeys, pin) => {
      const server = await serve({ hosts: hostKeys, login: key, host: addressFor(use) });
      const { action, expectServed } = await arrange(use, key, server, hosts[pin].public, true);

      // A refused use is held against the server's log first, which a red then prints.
      const { settled, row } = await useOnce(PINNED_PATH, key, action, (run) =>
        run().catch((err: unknown) => err),
      );
      const log = await server.close();

      expect(loggedConnections(log), log).toStrictEqual([
        { client: PINNED_CLIENT, exchange: PQ_KEX, hostKey: KEY_TYPE[pin], login: loginOf(key) },
      ]);
      expectServed(settled);
      expect(row).toMatchObject({ success: true, detail: { pq_key_exchange: true } });
    },
    ROW_TIMEOUT_MS,
  );

  it(
    "a second connection that sends no version is in the log's list, so one connection there is the use's alone",
    async () => {
      const server = await serve({ hosts: ["ed25519"], login: "ed25519" });
      await new Promise<void>((resolve, reject) => {
        const raw = connect(server.port, server.host);
        raw.setTimeout(10_000, () => raw.destroy(new Error("no greeting")));
        raw.once("error", reject);
        // sshd names a connection in its log before it greets.
        raw.once("data", () => raw.destroy());
        raw.once("close", () => resolve());
      });
      const { action } = await arrange("ssh", "ed25519", server, hosts.ed25519.public, true);
      await useOnce(PINNED_PATH, "ed25519", action, (run) => run());
      const log = await server.close();

      expect(loggedConnections(log), log).toStrictEqual([
        { client: undefined, exchange: undefined, hostKey: undefined, login: undefined },
        {
          client: PINNED_CLIENT,
          exchange: PQ_KEX,
          hostKey: KEY_TYPE.ed25519,
          login: loginOf("ed25519"),
        },
      ]);
    },
    ROW_TIMEOUT_MS,
  );

  describe("a server without the exchange, under pq_key_exchange", () => {
    const TEXT = VaultError.pqKeyExchangeRequired("refused").message;

    it.each(["ssh", "sftp", "git"] as const)(
      "%s against the ssh2 server, which has no ML-KEM: PQ_KEY_EXCHANGE_REQUIRED in the fixed text alone, no login tried",
      async (use) => {
        const server = await startSftpSshServer({
          user: USER,
          authorizedKey: users.ed25519.public,
          root: files,
        });
        servers.push(server);
        const target = { host: LOOPBACK, port: server.port, user: USER };
        const { action } = await arrange(use, "ed25519", target, server.hostKeyLine, true);

        const { settled, row } = await useOnce(PINNED_PATH, "ed25519", action, (run) =>
          expectVaultError(run, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED),
        );

        expect(settled.message).toBe(TEXT);
        expect(server.seen).toMatchObject({ connections: 1, methods: [] });
        expect(row).toMatchObject({
          success: false,
          detail: { pq_key_exchange: true, error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED },
        });
      },
      ROW_TIMEOUT_MS,
    );

    it.each(USES)(
      "%s against sshd held to curve25519-sha256: refused, no login; the render, whose ssh says nothing of it, ends RENDER_FAILED at connect",
      async (use) => {
        const server = await serve({
          hosts: ["ed25519"],
          login: "ed25519",
          kex: "curve25519-sha256",
          host: addressFor(use),
        });
        const { action } = await arrange(use, "ed25519", server, hosts.ed25519.public, true);
        const code =
          use === "render" ? ErrorCode.RENDER_FAILED : ErrorCode.PQ_KEY_EXCHANGE_REQUIRED;

        const { settled, row } = await useOnce(PINNED_PATH, "ed25519", action, (run) =>
          expectVaultError(run, code),
        );
        const log = await server.close();

        expect(settled.message).toBe(use === "render" ? VaultError.renderFailed().message : TEXT);
        expect(loggedConnections(log), log).toStrictEqual([
          {
            client: PINNED_CLIENT,
            exchange: "(no match)",
            hostKey: undefined,
            login: undefined,
          },
        ]);
        expect(row).toMatchObject({
          success: false,
          detail: {
            pq_key_exchange: true,
            error: code,
            ...(use === "render" ? { reason: "connect", written: "no" } : {}),
          },
        });
      },
      ROW_TIMEOUT_MS,
    );
  });

  it(
    "the agent socket signs with a hybrid key for a session bound to a hybrid host key: a consumer's own ssh logs in, one row names host and key type",
    async () => {
      const server = await serve({ hosts: ["ed25519", "hybrid"], login: "hybrid" });
      const pin = `[${LOOPBACK}]:${String(server.port)} ${hosts.hybrid.public}`;
      await engine.setInjectionPolicy("secret://agent-key", {
        host_allowlist: [LOOPBACK],
        ssh_agent_socket: true,
      });
      await engine.setConnectionConfig("secret://agent-key", { ssh: { known_hosts: [pin] } });
      engine.grantPolicy(
        {
          secretId: ids["agent-key"] as string,
          principalType: PrincipalType.AGENT,
          principalId: CONSUMER,
          permissions: ["use"],
        },
        "test-admin",
      );
      const reported: string[] = [];
      const socket = await AgentSocketServer.start({
        socketPath: join(dir, "agent.sock"),
        consumer: CONSUMER,
        engine,
        onError: (err) => reported.push(`${err.code}: ${err.message}`),
      });
      const knownHosts = writeKnownHosts([pin]);
      const identity = writeIdentityFile(users.hybrid.public);
      let ran: { stdout: string; stderr: string };
      try {
        // A failed run rejects with an error that carries both streams.
        ran = await promisify(execFile)(
          join(PREFIX as string, "bin", "ssh"),
          [
            ...sshHardeningArgs(knownHosts, identity.file, 10, true),
            "-v",
            "-p",
            String(server.port),
            "-l",
            server.user,
            "--",
            LOOPBACK,
            "echo served",
          ],
          { env: buildSshEnv(socket.socketPath, []), encoding: "utf8", timeout: 25_000 },
        ).catch((err: unknown) => err as { stdout: string; stderr: string });
      } finally {
        await socket.stop();
        knownHosts.dispose();
        identity.dispose();
      }
      const log = await server.close();

      expect(loggedConnections(log), `${ran.stderr}\n${log}`).toStrictEqual([
        { client: PINNED_CLIENT, exchange: PQ_KEX, hostKey: HYBRID, login: loginOf("hybrid") },
      ]);
      expect(ran.stderr).toContain("bound agent to hostkey");
      expect(ran.stdout).toBe("served\n");
      expect(reported).toEqual([]);
      const rows = secretUseRows(engine, ids["agent-key"]);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        success: true,
        principal_id: CONSUMER,
        detail: { context: "ssh_agent", host: LOOPBACK, key_type: HYBRID },
      });
    },
    ROW_TIMEOUT_MS,
  );

  // Skipped where the host's own client comes to list the type: Debian 12's 9.2p1 and Ubuntu
  // 26.04's 10.2p1 do not. Row by row: vitest counts no row of a skipped block inside a skipped one.
  describe("the host's own client, which does not know the hybrid type", () => {
    it.skipIf(!SYSTEM_CLIENT_LACKS_THE_TYPE).each(USES)(
      "%s with a hybrid key, the field not set: SSH_CLIENT_UNSUPPORTED, no connection reaches the server",
      async (use) => {
        const server = await serve({
          hosts: ["ed25519"],
          login: "hybrid",
          host: addressFor(use),
        });
        const { action } = await arrange(use, "hybrid", server, hosts.ed25519.public, false);

        const { settled, row } = await useOnce(SYSTEM_PATH, "hybrid", action, (run) =>
          expectVaultError(run, ErrorCode.SSH_CLIENT_UNSUPPORTED),
        );
        const log = await server.close();

        expect(settled.message).toBe(VaultError.sshClientLacksKeyType("read").message);
        expect(/^Connection from /m.test(log), log).toBe(false);
        expect(row).toMatchObject({
          success: false,
          detail: { error: ErrorCode.SSH_CLIENT_UNSUPPORTED },
        });
      },
      ROW_TIMEOUT_MS,
    );

    // The client passes over a pin it cannot read. With an Ed25519 key nothing asks for the type,
    // so these uses end in the words of a wrong host, not of an old client.
    it.skipIf(!SYSTEM_CLIENT_LACKS_THE_TYPE).each<[KeyName[], ErrorCode, string]>([
      [["ed25519", "hybrid"], ErrorCode.SSH_HOST_KEY_MISMATCH, "host_key"],
      [["hybrid"], ErrorCode.SSH_CONNECT_FAILED, "connect"],
    ])(
      "an Ed25519 key, the one pin hybrid, a host that shows %j: the bootstrap ends %s, the render's row reads %s",
      async (hostKeys, code, reason) => {
        const door = await serve({ hosts: hostKeys, login: "ed25519" });
        await engine.setInjectionPolicy("secret://password", {
          command_allowlist: ["ssh"],
          ssh_bootstrap: {
            host: door.host,
            port: door.port,
            user: door.user,
            host_keys: [hosts.hybrid.public],
            install_keys: [users.ed25519.public],
            sudoers: false,
          },
        });
        await withProcessEnv({ PATH: SYSTEM_PATH }, () =>
          expectVaultError(
            () =>
              engine.useSecret("secret://password", {
                type: "ssh",
                operation: "bootstrap",
                host: door.host,
                port: door.port,
                user: door.user,
                public_key: users.ed25519.public,
              }),
            code,
          ),
        );
        expect((await engine.getSecretInfo("secret://password")).status).toBe(SecretStatus.ACTIVE);

        const server = await serve({ hosts: hostKeys, login: "ed25519", host: HOST as string });
        const { action } = await arrange("render", "ed25519", server, hosts.hybrid.public, false);
        const { row } = await useOnce(SYSTEM_PATH, "ed25519", action, (run) =>
          expectVaultError(run, ErrorCode.RENDER_FAILED),
        );
        expect(row).toMatchObject({
          success: false,
          detail: { error: ErrorCode.RENDER_FAILED, reason, written: "no" },
        });
      },
      ROW_TIMEOUT_MS,
    );
  });
});
