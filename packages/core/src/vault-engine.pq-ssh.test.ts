import { execFile, spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { InjectionPolicy, InjectionPolicyInput, UseSecretAction } from "@harpoc/shared";
import {
  AAD_SECRET_PAYLOAD,
  ErrorCode,
  injectionPolicyInputSchema,
  SSH_HOST_KEY_TYPES,
  VaultError,
  vaultText,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import { holdSlide, makeApiKey, secretUseRows } from "./__fixtures__/engine-seams.js";
import { internals as internalsOf, unparsed } from "./__fixtures__/render-suite.js";
import { OK_STEP } from "./injection/__fixtures__/git-suite.js";
import { nativeSsh, resolveNativeSshClient } from "./injection/__fixtures__/native-ssh-client.js";
import { approval, ENTRY_ONE, keyPolicy } from "./injection/__fixtures__/render-entries.js";
import {
  answerSshList,
  CLASSICAL_LIST,
  COUNTED_LISTS,
  KEX_NOT_AGREED,
  KEX_OPTION,
  kexOption,
  PQ_KEX,
  PQ_LIST,
} from "./injection/__fixtures__/ssh-kex.js";
import { BLOCK, BOOT, HOST_KEY } from "./injection/__fixtures__/ssh-public-keys.js";
import { resolveSupportedGit } from "./injection/__fixtures__/supported-git.js";
import { GitInjector } from "./injection/git-injector.js";
import { executeSftpAction } from "./injection/sftp-injector.js";
import { runRender } from "./injection/sftp-render.js";
import type { DuplexChild } from "./injection/spawn-captured.js";
import { spawnCaptured, spawnDuplex } from "./injection/spawn-captured.js";
import type { SshPublicKey } from "./injection/ssh-common-keys.js";
import { parseSshPublicKeys } from "./injection/ssh-common-keys.js";
import { runBootstrap } from "./injection/ssh-injector-bootstrap.js";
import { SshInjector } from "./injection/ssh-injector.js";
import { forceJobWrapperUnavailableForTests } from "./injection/win32-job-wrapper.js";
import type { SftpRenderSeam, SshBootstrapSeam } from "./vault-engine.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFile: vi.fn(actual.execFile), spawn: vi.fn(actual.spawn) };
});
vi.mock("./injection/spawn-captured.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/spawn-captured.js")>();
  return { ...actual, spawnCaptured: vi.fn(), spawnDuplex: vi.fn() };
});
vi.mock("./injection/git-injector-version.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./injection/git-injector-version.js")>();
  return {
    ...actual,
    readGitVersion: () => Promise.resolve({ major: 2, minor: 51, patch: 0 }),
  };
});

const { spawnCaptured: realSpawnCaptured } = await vi.importActual<
  typeof import("./injection/spawn-captured.js")
>("./injection/spawn-captured.js");

// The five uses resolve the leg's own binaries, which the mocked seams then never run. A host
// without a native ssh and sftp, or without a git the vault takes, skips.
const CLIENTS =
  nativeSsh() !== null && resolveNativeSshClient("sftp") !== null && resolveSupportedGit() !== null;
const describeUses = describe.skipIf(!CLIENTS);

const KEY = "secret://k";
const PASSWORD = "secret://pw";
const SLOT = "secret://bot-token";
const HOST = "h1.example";
const CLIENT_TEXT = VaultError.pqKeyExchangeRequired("ssh-client").message;
const SERVER_TEXT = VaultError.pqKeyExchangeRequired("refused").message;
const POSTURE = { network_isolation: false, fs_isolation: false };

interface EngineInternals {
  sshBootstrap: SshBootstrapSeam;
  sftpRender: SftpRenderSeam;
}

interface PqUse {
  use: string;
  handle: string;
  action: UseSecretAction;
  policy: InjectionPolicyInput;
  /** The row's fields before a spawn. */
  row: Record<string, unknown>;
  /** What the use answers where ssh ends at 255 for a refused exchange, saying so or not. */
  refused: { code: ErrorCode; message?: string; row: Record<string, unknown> };
  /** At `LogLevel=ERROR` ssh says nothing of a refused exchange. */
  silent?: true;
}

const TARGETS: InjectionPolicyInput = {
  command_allowlist: ["ssh", "sftp", "git"],
  host_allowlist: [HOST],
};
const REFUSED = { code: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, message: SERVER_TEXT };
const LIST = {
  type: "sftp",
  host: HOST,
  user: "deploy",
  operation: "list",
  remote_path: "/srv",
} as const;
const SFTP_ROW = {
  context: "sftp",
  host: HOST,
  operation: "list",
  port: null,
  remote_path: "/srv",
  local_path: null,
  ...POSTURE,
};
const RENDER_ROW = {
  context: "sftp",
  host: HOST,
  port: 22,
  user: "deploy",
  operation: "render",
  entry: "pem",
  remote_path: ENTRY_ONE.path,
};
const BOOT_ROW = {
  context: "ssh",
  operation: "bootstrap",
  host: HOST,
  port: 22,
  user: "ubuntu",
  key_fingerprint: expect.stringMatching(/^SHA256:/) as unknown,
  sudoers: false,
};

const USES: PqUse[] = [
  {
    use: "ssh",
    handle: KEY,
    action: { type: "ssh", host: HOST, user: "deploy", command: "whoami" },
    policy: TARGETS,
    row: { context: "ssh", host: HOST, user: "deploy" },
    refused: { ...REFUSED, row: { context: "ssh", host: HOST, user: "deploy", ...POSTURE } },
  },
  {
    use: "sftp",
    handle: KEY,
    action: LIST,
    policy: TARGETS,
    row: SFTP_ROW,
    refused: { ...REFUSED, row: SFTP_ROW },
  },
  {
    use: "git over ssh",
    handle: KEY,
    action: { type: "git", operation: "ls-remote", repository: `git@${HOST}:org/repo.git` },
    policy: TARGETS,
    row: { context: "git", operation: "ls-remote", host: HOST },
    refused: {
      ...REFUSED,
      row: { context: "git", operation: "ls-remote", host: HOST, transport: "ssh", ...POSTURE },
    },
  },
  {
    use: "the sftp render",
    handle: KEY,
    action: unparsed({ type: "sftp", operation: "render", entry: "pem" }),
    policy: keyPolicy([ENTRY_ONE]),
    row: RENDER_ROW,
    refused: {
      code: ErrorCode.RENDER_FAILED,
      row: { ...RENDER_ROW, slots: [SLOT], written: "no", ...POSTURE, reason: "connect" },
    },
    silent: true,
  },
  {
    use: "the ssh bootstrap",
    handle: PASSWORD,
    action: BOOT,
    policy: { command_allowlist: ["ssh"], ssh_bootstrap: BLOCK },
    row: BOOT_ROW,
    refused: {
      code: ErrorCode.SSH_CONNECT_FAILED,
      row: {
        ...BOOT_ROW,
        outcome: "refused",
        secret_ended: false,
        exit_code: 255,
        timed_out: false,
        ...POSTURE,
      },
    },
    silent: true,
  },
];

const PEM = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs1", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
}).privateKey;

let tempDir: string;
let engine: VaultEngine;
let ids: Record<string, string>;
let spawned: string[];

const at = (): EngineInternals => internalsOf<EngineInternals>(engine);

/** The seams where ssh would run: each records what it was handed, `argv` or `GIT_SSH_COMMAND`, and ends as ssh does for a refused exchange. */
function endAt255(stderr: string): void {
  const seen = { ...OK_STEP, exit_code: 255, stderr };
  vi.mocked(spawnCaptured).mockImplementation((_command, argv, opts) => {
    spawned.push(opts.env.GIT_SSH_COMMAND ?? argv.join(" "));
    return Promise.resolve(seen);
  });
  vi.mocked(spawnDuplex).mockImplementation((_command, argv) => {
    spawned.push(argv.join(" "));
    const child: DuplexChild = {
      write: (chunk) => {
        chunk.fill(0);
        return Promise.resolve();
      },
      onData: () => undefined,
      end: () => undefined,
      abort: () => undefined,
      settled: Promise.resolve(seen),
    };
    return Promise.resolve(child);
  });
}

async function arrange(use: PqUse, pqKeyExchange: boolean): Promise<void> {
  await engine.setInjectionPolicy(use.handle, { ...use.policy, pq_key_exchange: pqKeyExchange });
  endAt255(use.silent ? "" : KEX_NOT_AGREED);
  resetDecrypted();
}

function rows(handle: string) {
  return secretUseRows(engine, ids[handle] as string)
    .reverse()
    .map((row) => ({ success: row.success, detail: row.detail }));
}

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-pq-ssh-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  ids = {
    [KEY]: await makeApiKey(engine, "k", PEM),
    [SLOT]: await makeApiKey(engine, "bot-token", randomBytes(18).toString("hex")),
    [PASSWORD]: await makeApiKey(engine, "pw", randomBytes(18).toString("base64url")),
  };
  await engine.setInjectionPolicy(SLOT, {
    render: { entries: [], approvals: [approval(ids[KEY] as string, ENTRY_ONE)] },
  });
  await engine.setConnectionConfig(KEY, {
    ssh: { known_hosts: [`${HOST} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA`] },
  });
  // The version read and the refusal of a Windows vault host are no matter of these rows.
  at().sshBootstrap = {
    ...at().sshBootstrap,
    refuseVaultHost: () => undefined,
    refuseOldClient: () => Promise.resolve(),
  };
  at().sftpRender = { ...at().sftpRender, refuseOldClient: () => Promise.resolve() };
  spawned = [];
  vi.mocked(execFile).mockImplementation(answerSshList(PQ_LIST));
});

afterEach(async () => {
  vi.mocked(execFile).mockReset();
  vi.mocked(spawn).mockReset();
  vi.mocked(spawnCaptured).mockReset();
  vi.mocked(spawnDuplex).mockReset();
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describeUses("the uses that run ssh, under pq_key_exchange", () => {
  it.each(USES)(
    "$use: the policy's requirement reaches the client's words, and a refused exchange leaves its rows flagged",
    async (use) => {
      await arrange(use, true);

      const err = await expectVaultError(
        () => engine.useSecret(use.handle, use.action),
        use.refused.code,
      );

      if (use.refused.message !== undefined) expect(err.message).toBe(use.refused.message);
      expect(spawned).toHaveLength(1);
      expect(spawned[0]).toContain(`-F none ${KEX_OPTION.join(" ")} `);
      expect(rows(use.handle).at(-1)).toStrictEqual({
        success: false,
        detail: { ...use.refused.row, error: use.refused.code, pq_key_exchange: true },
      });
      expect(rows(use.handle).every((row) => row.detail?.pq_key_exchange === true)).toBe(true);
    },
  );

  it.each(USES.flatMap((use) => COUNTED_LISTS.map((listing) => ({ ...use, ...listing }))))(
    "$use, a client that lists $client: the option holds the counted names of that list and no other, the vault's order",
    async ({ list, names, ...use }) => {
      await arrange(use, true);
      vi.mocked(execFile).mockImplementation(answerSshList(list));

      await expectVaultError(() => engine.useSecret(use.handle, use.action), use.refused.code);

      expect(spawned).toHaveLength(1);
      expect(spawned[0]).toContain(`-F none ${kexOption(names).join(" ")} `);
      expect(vi.mocked(execFile)).toHaveBeenCalledTimes(1);
    },
  );

  it.each(USES)(
    "$use: a client without the name is refused, no spawn, one failed row with the flag",
    async (use) => {
      await arrange(use, true);
      vi.mocked(execFile).mockImplementation(answerSshList(CLASSICAL_LIST));

      const err = await expectVaultError(
        () => engine.useSecret(use.handle, use.action),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      expect(err.message).toBe(CLIENT_TEXT);
      expect(spawned).toEqual([]);
      expect(rows(use.handle)).toStrictEqual([
        {
          success: false,
          detail: { ...use.row, error: ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, pq_key_exchange: true },
        },
      ]);
      expect(rows(SLOT)).toEqual([]);
    },
  );

  it.each(USES.filter((use) => use.silent))(
    "$use: the client is asked before anything is decrypted",
    async (use) => {
      await arrange(use, true);
      vi.mocked(execFile).mockImplementation(answerSshList(null));

      await expectVaultError(
        () => engine.useSecret(use.handle, use.action),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );

      for (const secretId of Object.values(ids)) {
        expect(decryptedFor(AAD_SECRET_PAYLOAD(secretId, 1))).toHaveLength(0);
      }
    },
  );

  it.each(USES.filter((use) => use.silent))(
    "$use: a client below the version floor is refused for that, its list not read",
    async (use) => {
      await arrange(use, true);
      const seam = use.use === "the sftp render" ? at().sftpRender : at().sshBootstrap;
      seam.refuseOldClient = () =>
        Promise.reject(VaultError.sshClientBelowFloor("8.3", "8.4", "render"));

      await expectVaultError(
        () => engine.useSecret(use.handle, use.action),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(vi.mocked(execFile)).toHaveBeenCalledTimes(0);
    },
  );

  it.each(USES)(
    "$use: without the field no option names an exchange, the client is not asked, no row is flagged",
    async (use) => {
      await arrange(use, false);

      const settled = await engine.useSecret(use.handle, use.action).then(
        () => undefined,
        (err: unknown) => err,
      );

      if (settled !== undefined) {
        expect((settled as VaultError).code === ErrorCode.PQ_KEY_EXCHANGE_REQUIRED).toBe(false);
      }
      expect(spawned).toHaveLength(1);
      expect(/kexalgorithms/i.test(spawned[0] as string)).toBe(false);
      expect(vi.mocked(execFile)).toHaveBeenCalledTimes(0);
      expect(rows(use.handle).some((row) => "pq_key_exchange" in (row.detail as object))).toBe(
        false,
      );
    },
  );

  describe.each([
    { client: "one that passes", list: PQ_LIST },
    { client: "one without the name", list: CLASSICAL_LIST },
  ])("a lock called while the client is asked, $client", ({ list }) => {
    it.each(USES.filter((use) => use.silent))(
      "$use: VAULT_LOCKED with no row, nothing decrypted, nothing spawned",
      async (use) => {
        await arrange(use, true);
        // The lock is called and waits, its keys still in memory: what the call decrypts or records now would succeed.
        const slide = holdSlide(engine);
        let locked: Promise<void> | undefined;
        vi.mocked(execFile).mockImplementation(((...args: Parameters<typeof execFile>) => {
          locked = engine.lock();
          return answerSshList(list)(...args);
        }) as typeof execFile);

        await expectVaultError(
          () => engine.useSecret(use.handle, use.action),
          ErrorCode.VAULT_LOCKED,
        );

        slide.release();
        await locked;
        expect(spawned).toEqual([]);
        for (const secretId of Object.values(ids)) {
          expect(decryptedFor(AAD_SECRET_PAYLOAD(secretId, 1))).toHaveLength(0);
        }
        await engine.unlock("password");
        expect(rows(use.handle)).toEqual([]);
      },
    );
  });

  // These three ask the client behind their decrypt, and the read takes no signal.
  describe.each([
    { client: "one that passes", list: PQ_LIST },
    { client: "one without the name", list: CLASSICAL_LIST },
  ])("a wipe that lands while the client is asked, $client", ({ list }) => {
    it.each(USES.filter((use) => !use.silent))(
      "$use: VAULT_LOCKED with the seal's one row, no child started",
      async (use) => {
        await arrange(use, true);
        vi.mocked(spawnCaptured).mockImplementation(realSpawnCaptured);
        forceJobWrapperUnavailableForTests(
          vaultText`no wrapper, so a child would be the use's own`,
        );
        vi.mocked(spawn).mockImplementation(() => {
          throw new Error("no child may start");
        });
        vi.mocked(execFile).mockImplementation(((...args: Parameters<typeof execFile>) => {
          void engine.lock().then(() => answerSshList(list)(...args));
        }) as typeof execFile);
        try {
          await expectVaultError(
            () => engine.useSecret(use.handle, use.action),
            ErrorCode.VAULT_LOCKED,
          );
        } finally {
          forceJobWrapperUnavailableForTests(null);
        }

        expect(vi.mocked(spawn)).toHaveBeenCalledTimes(0);
        await engine.unlock("password");
        expect(rows(use.handle)).toStrictEqual([
          {
            success: false,
            detail: {
              handle: use.handle,
              context: use.action.type,
              error: ErrorCode.VAULT_LOCKED,
              pq_key_exchange: true,
            },
          },
        ]);
      },
    );
  });
});

describeUses("a policy no schema has parsed, its pq_key_exchange truthy and not true", () => {
  const POLICY = {
    ...injectionPolicyInputSchema.parse(TARGETS),
    pq_key_exchange: 1,
  } as unknown as InjectionPolicy;
  const CONFIG = { ssh: { known_hosts: [`${HOST} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA`] } };
  const secret = () => new Uint8Array(Buffer.from(PEM));
  const bare = parseSshPublicKeys([HOST_KEY], SSH_HOST_KEY_TYPES) as SshPublicKey[];

  // The render and the bootstrap have their client asked by the engine, whose reading is truthy too.
  it.each<{ injector: string; asks: number; run: () => Promise<unknown> }>([
    {
      injector: "SshInjector",
      asks: 1,
      run: () =>
        new SshInjector(null).executeWithSecret(
          { type: "ssh", host: HOST, user: "deploy", command: "whoami" },
          secret(),
          POLICY,
          CONFIG,
        ),
    },
    {
      injector: "GitInjector",
      asks: 1,
      run: () =>
        new GitInjector(null).executeWithSecret(
          { type: "git", operation: "ls-remote", repository: `git@${HOST}:org/repo.git` },
          secret(),
          POLICY,
          CONFIG,
        ),
    },
    {
      injector: "executeSftpAction",
      asks: 1,
      run: () => executeSftpAction(LIST, secret(), POLICY, CONFIG),
    },
    {
      injector: "runRender",
      asks: 0,
      run: () =>
        runRender(
          {
            sshPath: "/usr/bin/ssh",
            entry: ENTRY_ONE,
            keyPem: PEM,
            content: Buffer.alloc(1),
            redact: [],
            timeoutMs: 1_000,
            policy: POLICY,
            pqKex: [PQ_KEX],
          },
          { signal: new AbortController().signal, written: "no" },
        ),
    },
    {
      injector: "runBootstrap",
      asks: 0,
      run: () =>
        runBootstrap({
          sshPath: "/usr/bin/ssh",
          host: HOST,
          port: 22,
          user: "ubuntu",
          hostKeys: bare,
          installKey: bare[0] as SshPublicKey,
          sudoers: false,
          password: Buffer.from(randomBytes(18).toString("base64url")),
          policy: POLICY,
          pqKex: [PQ_KEX],
          budgetMs: 1_000,
        }),
    },
  ])("$injector takes it as the requirement", async ({ asks, run }) => {
    endAt255("");

    await run().catch(() => undefined);

    expect(vi.mocked(execFile)).toHaveBeenCalledTimes(asks);
    expect(spawned).toHaveLength(1);
    expect(spawned[0]).toContain(`-F none ${KEX_OPTION.join(" ")} `);
  });
});
