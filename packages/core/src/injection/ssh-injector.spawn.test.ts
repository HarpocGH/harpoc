import { execFile, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, posix } from "node:path";
import type { Mock } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ConnectionConfig, InjectionPolicy, SshAction } from "@harpoc/shared";
import { ErrorCode, maxUnixSocketPathBytes, VaultError } from "@harpoc/shared";
import type { AuditLogger } from "../audit/audit-logger.js";
import { agentSocketAccepts } from "./__fixtures__/agent-socket.js";
import { OK_STEP } from "./__fixtures__/git-suite.js";
import { preferNativeSsh, resolveNativeSshClient } from "./__fixtures__/native-ssh-client.js";
import {
  answerSshList,
  askAgent,
  CLASSICAL_LIST,
  KEX_NAME_UNKNOWN,
  KEX_NOT_AGREED,
  KEX_OPTION,
  PQ_KEX,
  PQ_LIST,
  sshListCalls,
} from "./__fixtures__/ssh-kex.js";
import { spawnCaptured } from "./spawn-captured.js";
import type { SpawnCapturedResult } from "./spawn-captured.js";
import { baseSshEnv, writeIdentityFile } from "./ssh-common.js";
import { readSshList } from "./ssh-common-version.js";
import { SshInjector } from "./ssh-injector.js";
import { system32Path } from "../win32-paths.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { overrideTempEnv, restoreTempEnv } from "./__fixtures__/temp-env.js";

vi.mock("./spawn-captured.js", () => ({ spawnCaptured: vi.fn() }));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFile: vi.fn(actual.execFile) };
});
vi.mock("./ssh-common.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./ssh-common.js")>();
  return { ...actual, writeIdentityFile: vi.fn(actual.writeIdentityFile) };
});

const { writeIdentityFile: realWriteIdentityFile } =
  await vi.importActual<typeof import("./ssh-common.js")>("./ssh-common.js");

// On Windows the ephemeral agent listens on a named pipe, which only the native
// Win32-OpenSSH client consumes through SSH_AUTH_SOCK; an MSYS build (the
// Git-bundled ssh a Git-Bash PATH resolves first) finds no agent and is refused
// before any spawn. The ssh injector resolves the bare name against the process
// PATH itself, so the native directory has to lead there, not only in the allowlist
// entry this suite pins (ssh-live-auth.test.ts pins the same client for the same reason).
preferNativeSsh();

const SSH = resolveNativeSshClient("ssh");
// Skipped where no native ssh client resolves (an MSYS/Cygwin build reads as absent).
const describeSsh = describe.skipIf(SSH === null);

const OK_RESULT: SpawnCapturedResult = { ...OK_STEP, stdout: "deploy" };

function makeKeyPem(): string {
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  return privateKey;
}

function policy(overrides: Partial<InjectionPolicy> = {}): InjectionPolicy {
  return {
    url_allowlist: [],
    command_allowlist: [],
    env_allowlist: [],
    host_allowlist: [],
    response_mode: "filtered",
    response_header_allowlist: [],
    network_isolation: false,
    fs_isolation: false,
    smtp_recipient_allowlist: [],
    imap_read_only: false,
    strict_tree_exit: false,
    proxy: false,
    ssh_agent_socket: false,
    local_dirs: [],
    ssh_bootstrap: null,
    render: { entries: [], approvals: [] },
    kept_response_headers: [],
    proxy_path_prefix: null,
    pq_key_exchange: false,
    ...overrides,
  };
}

const ACTION: SshAction = {
  type: "ssh",
  host: "deploy.example.com",
  user: "deploy",
  command: "whoami",
};

const SSH_CONFIG: ConnectionConfig = {
  ssh: { known_hosts: ["deploy.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"] },
};
const PEM_ARMOR = "PRIVATE KEY";
const UNREADABLE =
  "the temporary directory's path holds a character the ssh client does not read as written";

/** A path as a quoted known-hosts value holds it: on win32 every `\` written as `/`. */
function quotedPath(path: string): string {
  return process.platform === "win32" ? path.replaceAll("\\", "/") : path;
}

/** The value of the `-o <name>="<value>"` word of `args`, its quotes taken off. */
function optionValue(args: string[], name: string): string {
  const word = args.find((a) => a.startsWith(`${name}="`)) ?? "";
  return word.slice(name.length + 2, -1);
}

// Positive-path assertions on the spawned ssh command: the hardening args, the
// agent-socket env and the key-redaction contract are load-bearing security
// behavior that the rejection tests never reach.
describeSsh("SshInjector spawn hardening (ssh resolvable)", () => {
  const injector = new SshInjector(null);
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_RESULT);
  });

  it("spawns ssh with strict host-key verification and batch-mode hardening", async () => {
    const keyPem = makeKeyPem();
    const result = await injector.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(keyPem)),
      policy({
        host_allowlist: ["deploy.example.com"],
        command_allowlist: [SSH as string],
      }),
      SSH_CONFIG,
    );

    expect(result.exit_code).toBe(0);
    expect(spawnMock).toHaveBeenCalledOnce();
    const [command, args, opts] = spawnMock.mock.calls[0] as [
      string,
      string[],
      { env: Record<string, string>; redact?: string[] },
    ];

    expect(command).toBe(SSH);
    expect(args.join(" ")).toContain("-F none");
    expect(args).toContain("StrictHostKeyChecking=yes");
    expect(args).toContain("IdentitiesOnly=yes");
    expect(args).toContain("BatchMode=yes");
    expect(args).toContain("PasswordAuthentication=no");
    expect(args.some((a) => a.startsWith("UserKnownHostsFile="))).toBe(true);
    const globalAt = args.findIndex((a) => a.startsWith("GlobalKnownHostsFile="));
    expect(args[globalAt - 1]).toBe("-o");
    expect(args[globalAt]).toMatch(/^GlobalKnownHostsFile="[^"]+global_known_hosts"$/);
    // The VALUE is double-quoted for ssh's readconf, which re-splits option
    // values on whitespace after argv: an unquoted path with a space (e.g. a
    // "C:/Users/a b/…" temp dir) reads as two known_hosts files and strict
    // checking refuses a correctly pinned host.
    const khArg = args.find((a) => a.startsWith("UserKnownHostsFile=")) as string;
    expect(khArg).toMatch(/^UserKnownHostsFile="[^"]+known_hosts"$/);
    expect(args.some((a) => a.startsWith("ConnectTimeout="))).toBe(true);
    // IdentitiesOnly restricts ssh to file-backed identities, so the vault-written
    // .pub of the ephemeral key must ride along or the agent key is never offered.
    const iIdx = args.indexOf("-i");
    expect(iIdx).toBeGreaterThan(-1);
    expect(args[iIdx + 1]).toMatch(/identity\.pub$/);
    // "--" ends option parsing so the host positional can never read as a flag.
    expect(args.slice(-5)).toEqual(["-l", "deploy", "--", "deploy.example.com", "whoami"]);

    // The private key reaches ssh only through the ephemeral agent socket:
    expect(opts.env.SSH_AUTH_SOCK).toBeTruthy();
    expect(args.every((a) => !a.includes(PEM_ARMOR))).toBe(true);
    expect(Object.values(opts.env).every((v) => !v.includes(PEM_ARMOR))).toBe(true);
    // and it is redacted from any captured output.
    expect(opts.redact).toContain(keyPem);
  });

  it("names the written known-hosts files through the quoting rule and the identity as written", async () => {
    let atSpawn: { args: string[]; pin: string } | undefined;
    spawnMock.mockImplementation((_cmd, args) => {
      atSpawn = {
        args: [...args],
        pin: readFileSync(optionValue(args, "UserKnownHostsFile"), "utf8"),
      };
      return Promise.resolve(OK_RESULT);
    });

    await injector.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
    );

    const { args, pin } = atSpawn as { args: string[]; pin: string };
    const knownHosts = optionValue(args, "UserKnownHostsFile");
    const written = join(tmpdir(), basename(dirname(knownHosts)));
    expect(knownHosts).toBe(quotedPath(join(written, "known_hosts")));
    expect(optionValue(args, "GlobalKnownHostsFile")).toBe(
      quotedPath(join(written, "global_known_hosts")),
    );
    const identity = args[args.indexOf("-i") + 1] as string;
    expect(identity).toBe(join(tmpdir(), basename(dirname(identity)), "identity.pub"));
    expect(pin).toBe(`${SSH_CONFIG.ssh?.known_hosts[0] as string}\n`);
  });

  it("passes a non-22 port as -p ahead of -l, leaving the positional tail intact", async () => {
    await injector.executeWithSecret(
      { ...ACTION, port: 2222 },
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
    );
    const [, args] = spawnMock.mock.calls[0] as [string, string[], { env: Record<string, string> }];
    expect(args.slice(-7)).toEqual([
      "-p",
      "2222",
      "-l",
      "deploy",
      "--",
      "deploy.example.com",
      "whoami",
    ]);
  });

  it("a null port is not sent: ssh is spawned without -p, the tail as without a port", async () => {
    await injector.executeWithSecret(
      { ...ACTION, port: null } as unknown as SshAction,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
    );
    const [, args] = spawnMock.mock.calls[0] as [string, string[], { env: Record<string, string> }];
    expect(args.includes("-p")).toBe(false);
    expect(args.includes("null")).toBe(false);
    expect(args.slice(-5)).toEqual(["-l", "deploy", "--", "deploy.example.com", "whoami"]);
  });

  it("leaves the port out of the detail where the action's port is null", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    await audited.executeWithSecret(
      { ...ACTION, port: null } as unknown as SshAction,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("port" in row.detail).toBe(false);
  });

  it("records the port in the secret.use detail when present", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    await audited.executeWithSecret(
      { ...ACTION, port: 2222 },
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ context: "ssh", host: "deploy.example.com", port: 2222 });
  });

  it("leaves the port out of the detail entirely when the action names none", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).not.toHaveProperty("port");
  });

  it("backs the agent identity with a vault-written .pub, removed after the invocation", async () => {
    let identityPath = "";
    let identityContentAtSpawn = "";
    spawnMock.mockImplementation((_cmd, args) => {
      identityPath = args[args.indexOf("-i") + 1] as string;
      identityContentAtSpawn = readFileSync(identityPath, "utf8");
      return Promise.resolve(OK_RESULT);
    });

    await injector.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({
        host_allowlist: ["deploy.example.com"],
        command_allowlist: [SSH as string],
      }),
      SSH_CONFIG,
    );

    // At spawn time the file exists and holds exactly the public line —
    // never any private key material.
    expectAbsent(identityContentAtSpawn, PEM_ARMOR);
    expect(identityContentAtSpawn).toMatch(/^ssh-rsa [A-Za-z0-9+/=]+ harpoc-ephemeral\n$/);
    // The per-invocation temp file is gone once the call completes.
    expect(existsSync(identityPath)).toBe(false);
  });

  // The agent's socket lives for the one command — serving at spawn, gone once the call settles.
  it("disposes the agent's socket once the call resolves", async () => {
    let sock = "";
    let servingAtSpawn = false;
    spawnMock.mockImplementation(async (_cmd, _args, opts) => {
      sock = opts.env.SSH_AUTH_SOCK ?? "";
      servingAtSpawn = await agentSocketAccepts(sock);
      return OK_RESULT;
    });

    await injector.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
    );

    expect(servingAtSpawn).toBe(true);
    expect(await agentSocketAccepts(sock)).toBe(false);
  });

  it("disposes the agent's socket when the call rejects past agent start", async () => {
    let sock = "";
    let servingAtSpawn = false;
    spawnMock.mockImplementation(async (_cmd, _args, opts) => {
      sock = opts.env.SSH_AUTH_SOCK ?? "";
      servingAtSpawn = await agentSocketAccepts(sock);
      throw VaultError.networkIsolationUnavailable("mocked");
    });

    await expect(
      injector.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
        SSH_CONFIG,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE });

    expect(servingAtSpawn).toBe(true);
    expect(await agentSocketAccepts(sock)).toBe(false);
  });

  // POSIX modes only: win32 serves the agent on a named pipe, no directory.
  it.skipIf(process.platform === "win32")(
    "serves the agent from a 0700 directory, captured at spawn time (Unix only)",
    async () => {
      let dirModeAtSpawn = 0;
      spawnMock.mockImplementation((_cmd, _args, opts) => {
        dirModeAtSpawn = statSync(dirname(opts.env.SSH_AUTH_SOCK ?? "")).mode & 0o777;
        return Promise.resolve(OK_RESULT);
      });

      await injector.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
        SSH_CONFIG,
      );

      expect(dirModeAtSpawn).toBe(0o700);
    },
  );

  // §4.5.3 layer 3 for the SSH context — the child gets a built
  // environment, never the vault process's own.
  it("spawns ssh with a built environment, not the vault's own", async () => {
    process.env.HARPOC_TEST_SSH_AMBIENT = "ambient-value";
    process.env.HARPOC_TEST_SSH_ALLOWED = "allowed-value";
    try {
      await injector.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({
          host_allowlist: ["deploy.example.com"],
          command_allowlist: [SSH as string],
          env_allowlist: ["HARPOC_TEST_SSH_ALLOWED"],
        }),
        SSH_CONFIG,
      );

      const [, , opts] = spawnMock.mock.calls[0] as [
        string,
        string[],
        { env: Record<string, string> },
      ];
      expect(opts.env.HARPOC_TEST_SSH_AMBIENT).toBeUndefined();
      expect(opts.env.HARPOC_TEST_SSH_ALLOWED).toBe("allowed-value");

      const expected = new Set([
        "PATH",
        "SystemRoot",
        "ProgramData",
        "SSH_AUTH_SOCK",
        "HARPOC_TEST_SSH_ALLOWED",
      ]);
      expect(Object.keys(opts.env).filter((k) => !expected.has(k))).toEqual([]);
    } finally {
      delete process.env.HARPOC_TEST_SSH_AMBIENT;
      delete process.env.HARPOC_TEST_SSH_ALLOWED;
    }
  });

  it.runIf(process.platform === "win32")(
    "passes ProgramData through to ssh.exe (Win32-OpenSSH exits 255 silently without it)",
    async () => {
      await injector.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({
          host_allowlist: ["deploy.example.com"],
          command_allowlist: [SSH as string],
        }),
        SSH_CONFIG,
      );
      const [, , opts] = spawnMock.mock.calls[0] as [
        string,
        string[],
        { env: Record<string, string> },
      ];
      expect(opts.env.ProgramData).toBe(process.env.ProgramData);
    },
  );
});

describeSsh("SshInjector network isolation (§4.5.3 layer 4)", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const isolatedPolicy = () =>
    policy({
      host_allowlist: ["deploy.example.com"],
      command_allowlist: [SSH as string],
      network_isolation: true,
    });

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_RESULT, isolation_mechanism: "unshare" });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      isolatedPolicy(),
      SSH_CONFIG,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [
      string,
      string[],
      { networkIsolation?: boolean },
    ];
    expect(opts.networkIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          network_isolation: true,
          isolation_mechanism: "unshare",
        }),
      }),
    );
  });

  it("audits and rethrows the fail-closed refusal from the seam", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.networkIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        isolatedPolicy(),
        SSH_CONFIG,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
          network_isolation: true,
        }),
      }),
    );
  });

  it("the host-key-mismatch denial carries the isolation posture", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_RESULT,
      exit_code: 255,
      stderr: "Host key verification failed.",
    });
    await expect(
      audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        isolatedPolicy(),
        SSH_CONFIG,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_HOST_KEY_MISMATCH });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: "SSH_HOST_KEY_MISMATCH",
          network_isolation: true,
        }),
      }),
    );
  });

  it("control: the host-key denial reports false under a non-isolating policy", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_RESULT,
      exit_code: 255,
      stderr: "Host key verification failed.",
    });
    await expect(
      audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
        SSH_CONFIG,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_HOST_KEY_MISMATCH });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: "SSH_HOST_KEY_MISMATCH",
          network_isolation: false,
        }),
      }),
    );
  });
});

describeSsh("SshInjector filesystem isolation (§4.5.3 layer 4)", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  const fsIsolatedPolicy = () =>
    policy({
      host_allowlist: ["deploy.example.com"],
      command_allowlist: [SSH as string],
      fs_isolation: true,
    });

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_RESULT, fs_isolation_mechanism: "landlock" });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      fsIsolatedPolicy(),
      SSH_CONFIG,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], { fsIsolation?: boolean }];
    expect(opts.fsIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          fs_isolation: true,
          fs_isolation_mechanism: "landlock",
        }),
      }),
    );
  });

  it("audits and rethrows the fail-closed refusal from the seam", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.fsIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        fsIsolatedPolicy(),
        SSH_CONFIG,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.FS_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.FS_ISOLATION_UNAVAILABLE,
          fs_isolation: true,
        }),
      }),
    );
  });

  it("the host-key-mismatch denial carries the filesystem-isolation posture", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_RESULT,
      exit_code: 255,
      stderr: "Host key verification failed.",
    });
    await expect(
      audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        fsIsolatedPolicy(),
        SSH_CONFIG,
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_HOST_KEY_MISMATCH });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: "SSH_HOST_KEY_MISMATCH",
          fs_isolation: true,
        }),
      }),
    );
  });

  it("defaults to an un-isolated spawn and audits fs_isolation: false", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_RESULT);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], { fsIsolation?: boolean }];
    expect(opts.fsIsolation).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ fs_isolation: false }),
      }),
    );
  });
});

describeSsh("SshInjector output sanitization on the row", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("marks the audited result row sanitized when the spawn seam redacted output", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_RESULT, redacted: true });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ context: "ssh", sanitized: true });
  });

  it("carries the descendant sweep's outcome onto the row of a timed-out spawn", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_RESULT,
      exit_code: null,
      timed_out: true,
      signal: "SIGKILL",
      descendant_sweep: { killed: 0, failed: true },
    });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      context: "ssh",
      timed_out: true,
      descendant_sweep: { killed: 0, failed: true },
    });
  });

  const OUTCOMES: {
    outcome: string;
    spawned: Partial<SpawnCapturedResult>;
    error: ErrorCode | undefined;
  }[] = [
    {
      outcome: "exit 255 without host-key text",
      spawned: {
        exit_code: 255,
        stderr: "ssh: connect to host deploy.example.com port 22: Connection refused",
      },
      error: ErrorCode.SSH_CONNECT_FAILED,
    },
    {
      outcome: "a timed-out run",
      spawned: { exit_code: null, timed_out: true, signal: "SIGKILL" },
      error: ErrorCode.PROCESS_TIMEOUT,
    },
    {
      outcome: "a spawn failure",
      spawned: { exit_code: null, spawn_failed: true },
      error: ErrorCode.SSH_CONNECT_FAILED,
    },
    {
      outcome: "a non-zero remote exit (1)",
      spawned: { exit_code: 1 },
      error: undefined,
    },
    { outcome: "a clean exit (0)", spawned: { exit_code: 0 }, error: undefined },
  ];

  it.each(OUTCOMES)(
    "classifies $outcome by result.error and the row's success",
    async ({ spawned, error }) => {
      const log = vi.fn();
      const audited = new SshInjector({ log } as unknown as AuditLogger);
      const settled = { ...OK_RESULT, ...spawned };
      spawnMock.mockResolvedValue(settled);
      const result = await audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
        SSH_CONFIG,
        "secret-1",
      );

      expect(result.error).toBe(error);
      expect(result.timed_out).toBe(settled.timed_out ? true : undefined);
      const row = log.mock.calls.at(-1)?.[0] as {
        success: boolean;
        detail: Record<string, unknown>;
      };
      expect(row.success).toBe(error === undefined);
      expect(row.detail).toMatchObject({
        context: "ssh",
        exit_code: settled.exit_code,
        timed_out: settled.timed_out,
      });
    },
  );

  it("carries the spawn tier onto the row as tree_kill", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_RESULT, tree_kill: "job" });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ context: "ssh", tree_kill: "job" });
  });

  it("writes no tree_kill key when the result carries none (POSIX)", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_RESULT);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("tree_kill" in row.detail).toBe(false);
  });

  it("threads the policy's strict_tree_exit into the spawn seam and onto the row", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_RESULT, tree_kill: "job", strict_tree_exit: true });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({
        host_allowlist: ["deploy.example.com"],
        command_allowlist: [SSH as string],
        strict_tree_exit: true,
      }),
      SSH_CONFIG,
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).toMatchObject({ strictTreeExit: true });
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ context: "ssh", tree_kill: "job", strict_tree_exit: true });
  });

  it("writes no strict_tree_exit key when the result carries none", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_RESULT);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).not.toHaveProperty("strictTreeExit", true);
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("strict_tree_exit" in row.detail).toBe(false);
  });

  it("leaves sanitized out of the row entirely when nothing was redacted", async () => {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_RESULT);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(makeKeyPem())),
      policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
      SSH_CONFIG,
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("sanitized" in row.detail).toBe(false);
    expect("descendant_sweep" in row.detail).toBe(false);
  });
});

/** A macOS runner's temporary root as `realpathSync` spells it, the longer of its two spellings. */
const DARWIN_TEMP_ROOT = `/private/var/folders/xx/${"x".repeat(30)}/T`;

describeSsh("SshInjector: a temporary directory the ssh client would not read as written", () => {
  const spawnMock = vi.mocked(spawnCaptured);
  let root: string;
  let percent: string;
  let saved: { TMPDIR?: string; TMP?: string; TEMP?: string };

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_RESULT);
    root = mkdtempSync(join(tmpdir(), "harpoc-"));
    percent = join(root, "a%b");
    mkdirSync(percent);
    saved = overrideTempEnv(root);
  });

  afterEach(() => {
    restoreTempEnv(saved);
    rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("keeps the agent's socket within darwin's bound under a macOS runner's temporary root", () => {
    const socket = posix.join(
      DARWIN_TEMP_ROOT,
      basename(root),
      "harpoc-agent-XXXXXX",
      "agent.sock",
    );
    const bytes = Buffer.byteLength(socket);
    expect(
      bytes,
      `on a macOS runner the agent's socket would be ${socket}, ${String(bytes)} bytes`,
    ).toBeLessThanOrEqual(maxUnixSocketPathBytes("darwin"));
  });

  async function refusedUse(): Promise<{ err: VaultError; log: Mock }> {
    const log = vi.fn();
    const audited = new SshInjector({ log } as unknown as AuditLogger);
    const err = await expectVaultError(
      () =>
        audited.executeWithSecret(
          ACTION,
          new Uint8Array(Buffer.from(makeKeyPem())),
          policy({ host_allowlist: ["deploy.example.com"], command_allowlist: [SSH as string] }),
          SSH_CONFIG,
          "secret-1",
        ),
      ErrorCode.FILE_IO_ERROR,
    );
    return { err, log };
  }

  function expectOneFailedRow(log: Mock): void {
    expect(log.mock.calls).toEqual([
      [
        {
          eventType: "secret.use",
          secretId: "secret-1",
          detail: {
            context: "ssh",
            host: "deploy.example.com",
            user: "deploy",
            error: ErrorCode.FILE_IO_ERROR,
          },
          success: false,
        },
      ],
    ]);
    expect(JSON.stringify(log.mock.calls).includes("a%b")).toBe(false);
  }

  it("a % in its name: refused FILE_IO_ERROR before any spawn, one failed row, the path in neither, nothing left", async () => {
    overrideTempEnv(percent);

    const { err, log } = await refusedUse();

    expect(err.message).toBe(UNREADABLE);
    expect(err.details).toBeUndefined();
    expect(spawnMock).toHaveBeenCalledTimes(0);
    expectOneFailedRow(log);
    expect(readdirSync(percent)).toEqual([]);
  });

  it("an identity file under it: refused FILE_IO_ERROR before any spawn, one failed row, the known-hosts files and the agent's directory gone", async () => {
    vi.mocked(writeIdentityFile).mockImplementationOnce((line) => {
      const outer = overrideTempEnv(percent);
      try {
        return realWriteIdentityFile(line);
      } finally {
        restoreTempEnv(outer);
      }
    });

    const { err, log } = await refusedUse();

    expect(err.message).toBe(UNREADABLE);
    expect(spawnMock).toHaveBeenCalledTimes(0);
    expectOneFailedRow(log);
    expect(readdirSync(root)).toEqual(["a%b"]);
    expect(readdirSync(percent)).toEqual([]);
  });
});

describe.runIf(process.platform === "win32")(
  "SshInjector refuses an MSYS/Cygwin ssh client",
  () => {
    const spawnMock = vi.mocked(spawnCaptured);
    let fixtureDir: string;
    let stub: string;
    const savedPath = process.env.PATH;

    beforeEach(() => {
      spawnMock.mockReset();
      spawnMock.mockResolvedValue(OK_RESULT);
      fixtureDir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-msys-ssh-")));
      stub = join(fixtureDir, "ssh.exe");
      writeFileSync(stub, "");
      writeFileSync(join(fixtureDir, "msys-2.0.dll"), "");
      process.env.PATH = fixtureDir;
    });

    afterEach(() => {
      process.env.PATH = savedPath;
      rmSync(fixtureDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    it("refuses before any spawn, with a failed secret.use row naming the code", async () => {
      const log = vi.fn();
      const injector = new SshInjector({ log } as unknown as AuditLogger);
      await expect(
        injector.executeWithSecret(
          ACTION,
          new Uint8Array(Buffer.from(makeKeyPem())),
          policy({
            host_allowlist: ["deploy.example.com"],
            command_allowlist: [stub],
          }),
          SSH_CONFIG,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.SSH_CLIENT_UNSUPPORTED });
      expect(spawnMock).toHaveBeenCalledTimes(0);
      expect(log).toHaveBeenCalledTimes(1);
      expect(log.mock.calls[0]?.[0]).toMatchObject({
        eventType: "secret.use",
        success: false,
        detail: expect.objectContaining({ error: "SSH_CLIENT_UNSUPPORTED" }),
      });
    });

    it("guard-flip: without the DLL the same stub is spawned", async () => {
      rmSync(join(fixtureDir, "msys-2.0.dll"));
      const injector = new SshInjector(null);
      await injector.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        policy({
          host_allowlist: ["deploy.example.com"],
          command_allowlist: [stub],
        }),
        SSH_CONFIG,
      );
      expect(spawnMock).toHaveBeenCalledOnce();
      const [command] = spawnMock.mock.calls[0] as [string, string[], unknown];
      expect(command.toLowerCase()).toBe(stub.toLowerCase());
    });
  },
);

const INBOX_SSH = process.platform === "win32" ? system32Path("OpenSSH", "ssh.exe") : null;

/** Whether the Windows inbox client lists the exchange: false off win32, where there is none, and where it is not installed. */
const INBOX_LISTS_PQ =
  INBOX_SSH !== null &&
  (
    spawnSync(INBOX_SSH, ["-Q", "kex"], {
      encoding: "utf8",
      timeout: 30_000,
      killSignal: "SIGKILL",
    }).stdout ?? ""
  )
    .split(/\r?\n/)
    .includes(PQ_KEX);

describeSsh("SshInjector under pq_key_exchange", () => {
  const spawnMock = vi.mocked(spawnCaptured);
  const listMock = vi.mocked(execFile);
  const ATTRIBUTION = { pq_key_exchange: true } as const;
  const TARGET = { context: "ssh", host: "deploy.example.com", user: "deploy" };
  const POSTURE = { network_isolation: false, fs_isolation: false };

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_RESULT);
    listMock.mockReset();
    listMock.mockImplementation(answerSshList(PQ_LIST));
    vi.stubEnv("HARPOC_TEST_KEX_ALLOWED", "allowed");
    vi.stubEnv("HARPOC_TEST_KEX_AMBIENT", "ambient");
  });

  afterEach(() => {
    listMock.mockReset();
    vi.unstubAllEnvs();
  });

  function use(overrides: Partial<InjectionPolicy> = {}) {
    const log = vi.fn();
    const pqPolicy = policy({
      host_allowlist: ["deploy.example.com"],
      command_allowlist: [SSH as string],
      pq_key_exchange: true,
      ...overrides,
    });
    const run = () =>
      new SshInjector({ log } as unknown as AuditLogger).executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(makeKeyPem())),
        pqPolicy,
        SSH_CONFIG,
        "secret-1",
        pqPolicy.pq_key_exchange ? ATTRIBUTION : undefined,
      );
    const rows = () =>
      log.mock.calls.map((call) => {
        const { detail, success } = call[0] as { detail: unknown; success: boolean };
        return { detail, success };
      });
    return { run, rows };
  }

  it("asks the server for the exchange alone, of a client whose own list holds it", async () => {
    await use({ env_allowlist: ["HARPOC_TEST_KEX_ALLOWED"] }).run();

    const [command, args] = spawnMock.mock.calls[0] as [string, string[], unknown];
    expect(command).toBe(SSH);
    expect(args.slice(0, 4)).toEqual(["-F", "none", ...KEX_OPTION]);
    expect(sshListCalls(listMock)).toEqual([
      {
        file: SSH,
        args: ["-Q", "kex"],
        env: [...Object.keys(baseSshEnv([])), "HARPOC_TEST_KEX_ALLOWED"].sort(),
        shell: false,
        timeout: 10_000,
      },
    ]);
  });

  it("without the field no option names an exchange and the client is not asked", async () => {
    await use({ pq_key_exchange: false }).run();

    const [, args] = spawnMock.mock.calls[0] as [string, string[], unknown];
    expect(args.filter((word) => /kex/i.test(word))).toEqual([]);
    expect(listMock).toHaveBeenCalledTimes(0);
  });

  it("a client without the name: no spawn, no file, one failed row with the flag", async () => {
    listMock.mockImplementation(answerSshList(CLASSICAL_LIST));
    vi.mocked(writeIdentityFile).mockClear();
    const { run, rows } = use();

    const err = await expectVaultError(run, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

    expect(err.message).toBe(VaultError.pqKeyExchangeRequired("ssh-client").message);
    expect(spawnMock).toHaveBeenCalledTimes(0);
    expect(writeIdentityFile).toHaveBeenCalledTimes(0);
    expect(rows()).toStrictEqual([
      {
        detail: { ...TARGET, error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, pq_key_exchange: true },
        success: false,
      },
    ]);
  });

  // The Windows inbox client (9.5p2 on build 26300) lists no post-quantum exchange. The row steps
  // aside where there is no such client and once Windows ships one that lists the name.
  it.skipIf(INBOX_SSH === null || !existsSync(INBOX_SSH) || INBOX_LISTS_PQ)(
    "the Windows inbox client itself is refused, reason ssh-client (skipped once its own ssh -Q kex holds the name)",
    async () => {
      const { execFile: realExecFile } =
        await vi.importActual<typeof import("node:child_process")>("node:child_process");
      listMock.mockImplementation(realExecFile);
      // Under the use's own environment the client answers a list, and the name is not on it.
      const list = await readSshList(INBOX_SSH as string, "kex", baseSshEnv([]));
      expect(list?.has("curve25519-sha256")).toBe(true);
      expect(list?.has(PQ_KEX)).toBe(false);
      listMock.mockClear();
      const { run, rows } = use({ command_allowlist: [INBOX_SSH as string] });

      const err = await expectVaultError(run, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      expect(err.message).toBe(VaultError.pqKeyExchangeRequired("ssh-client").message);
      expect(listMock.mock.calls.map((call) => call[0])).toEqual([INBOX_SSH]);
      expect(spawnMock).toHaveBeenCalledTimes(0);
      expect(rows()).toHaveLength(1);
    },
  );

  it.each([
    ["refused", KEX_NOT_AGREED],
    ["ssh-client", KEX_NAME_UNKNOWN],
  ] as const)(
    "exit 255 with ssh's own line throws reason %s, one failed row, nothing of the line in either",
    async (reason, stderr) => {
      spawnMock.mockResolvedValue({ ...OK_RESULT, exit_code: 255, stdout: "", stderr });
      const { run, rows } = use();

      const err = await expectVaultError(run, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

      expect(err.message).toBe(VaultError.pqKeyExchangeRequired(reason).message);
      expect(err.details).toBeUndefined();
      expect(rows()).toStrictEqual([
        {
          detail: {
            ...TARGET,
            error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
            ...POSTURE,
            pq_key_exchange: true,
          },
          success: false,
        },
      ]);
    },
  );

  it("the same words at exit 0 stay a result", async () => {
    spawnMock.mockResolvedValue({ ...OK_RESULT, stderr: KEX_NOT_AGREED });
    const { run, rows } = use();

    const result = await run();

    expect(result).toMatchObject({ exit_code: 0, stdout: "deploy", stderr: KEX_NOT_AGREED });
    expect(result.error).toBeUndefined();
    expect(rows().map((row) => row.success)).toEqual([true]);
  });

  it("the same words of the remote command's own ssh, at its exit 255, stay a result: the agent was asked", async () => {
    spawnMock.mockImplementation(async (_command, _args, opts) => {
      await askAgent(opts.env.SSH_AUTH_SOCK as string);
      return { ...OK_RESULT, exit_code: 255, stdout: "", stderr: KEX_NOT_AGREED };
    });

    const result = await use().run();

    expect(result).toMatchObject({
      exit_code: 255,
      stderr: KEX_NOT_AGREED,
      error: ErrorCode.SSH_CONNECT_FAILED,
    });
  });

  it.each<[string, Partial<InjectionPolicy>, Partial<SpawnCapturedResult>, ErrorCode | undefined]>([
    [
      "without the field",
      { pq_key_exchange: false },
      { exit_code: 255 },
      ErrorCode.SSH_CONNECT_FAILED,
    ],
    ["at a remote exit of 1", {}, { exit_code: 1 }, undefined],
    [
      "in a run the time limit ended",
      {},
      { exit_code: 255, timed_out: true },
      ErrorCode.PROCESS_TIMEOUT,
    ],
  ])("the same words %s keep the use's own answer", async (_when, overrides, spawned, error) => {
    spawnMock.mockResolvedValue({ ...OK_RESULT, stderr: KEX_NOT_AGREED, ...spawned });

    expect((await use(overrides).run()).error).toBe(error);
  });

  it("a dead host keeps its code under the field", async () => {
    spawnMock.mockResolvedValue({
      ...OK_RESULT,
      exit_code: 255,
      stderr: "ssh: connect to host deploy.example.com port 22: Connection refused\r\n",
    });

    expect((await use().run()).error).toBe(ErrorCode.SSH_CONNECT_FAILED);
  });
});
