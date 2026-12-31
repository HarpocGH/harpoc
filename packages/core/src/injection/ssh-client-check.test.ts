import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicyInput, UseSecretAction } from "@harpoc/shared";
import { ErrorCode, SecretStatus, VaultError } from "@harpoc/shared";
import { assertNativeWin32SshClient, baseSshEnv, writeIdentityFile } from "./ssh-common.js";
import { expectVaultError } from "@harpoc/test-utils";
import { makeApiKey, secretUseRows, storeOf } from "../__fixtures__/engine-seams.js";
import { internals, unparsed } from "../__fixtures__/render-suite.js";
import type { SecretManager } from "../secrets/secret-manager.js";
import type { SftpRenderSeam, SshBootstrapSeam } from "../vault-engine.js";
import { VaultEngine } from "../vault-engine.js";
import { readSshFixture } from "./__fixtures__/agent-client.js";
import { agentSocketAccepts } from "./__fixtures__/agent-socket.js";
import { OK_STEP } from "./__fixtures__/git-suite.js";
import { approval, ENTRY_ONE, keyPolicy } from "./__fixtures__/render-entries.js";
import { answerSshList, PQ_LIST, sshListCalls } from "./__fixtures__/ssh-kex.js";
import {
  B0,
  BLOCK,
  BOOT,
  FP_HOST,
  FP_HYBRID,
  HOST_KEY,
  KEY_HYBRID,
} from "./__fixtures__/ssh-public-keys.js";
import type { DuplexChild } from "./spawn-captured.js";
import { spawnCaptured, spawnDuplex } from "./spawn-captured.js";
import { EphemeralSshAgent } from "./ssh-agent/index.js";
import type { HybridListing } from "./ssh-common-version.js";
import { refuseClientWithoutKeyType } from "./ssh-common-version.js";

vi.mock("../crypto/argon2.js", async (importOriginal) =>
  (await import("../__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFile: vi.fn(actual.execFile) };
});
vi.mock("./spawn-captured.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./spawn-captured.js")>();
  return { ...actual, spawnCaptured: vi.fn(), spawnDuplex: vi.fn() };
});
vi.mock("./ssh-common.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./ssh-common.js")>();
  return { ...actual, writeIdentityFile: vi.fn(actual.writeIdentityFile) };
});
vi.mock("./git-injector-version.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./git-injector-version.js")>();
  return {
    ...actual,
    readGitVersion: () => Promise.resolve({ major: 2, minor: 51, patch: 0 }),
  };
});

const { writeIdentityFile: realWriteIdentityFile } =
  await vi.importActual<typeof import("./ssh-common.js")>("./ssh-common.js");

let dir: string;
let ssh: string;

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-ssh-check-")));
  ssh = join(dir, "ssh.exe");
  writeFileSync(ssh, "");
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe.runIf(process.platform === "win32")("assertNativeWin32SshClient (win32)", () => {
  it("passes a client with neither runtime DLL beside it", () => {
    expect(() => assertNativeWin32SshClient(ssh)).not.toThrow();
  });

  it.each(["msys-2.0.dll", "cygwin1.dll"])(
    "refuses a client with %s beside it, naming the directory only",
    async (dll) => {
      writeFileSync(join(dir, dll), "");
      const err = await expectVaultError(
        () => assertNativeWin32SshClient(ssh),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );
      expect(err.statusCode).toBe(501);
      expect(err.message).toContain(dir);
      expect(err.message).not.toContain(ssh);
      expect(err.message).toContain("C:\\Windows\\System32\\OpenSSH\\ssh.exe");
    },
  );

  it("ignores a DLL that is a directory, not a file", () => {
    mkdirSync(join(dir, "msys-2.0.dll"));
    expect(() => assertNativeWin32SshClient(ssh)).not.toThrow();
  });
});

describe.runIf(process.platform !== "win32")("assertNativeWin32SshClient (POSIX)", () => {
  it("is a no-op off win32, even with the DLL beside the client", () => {
    writeFileSync(join(dir, "msys-2.0.dll"), "");
    expect(() => assertNativeWin32SshClient(ssh)).not.toThrow();
  });
});

const HYBRID_TYPE = "ssh-mldsa44-ed25519";
const OLDER_TYPES = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"];
const HYBRID_TYPES = [...OLDER_TYPES, HYBRID_TYPE];
const LACKS_TEXT =
  "Unsupported ssh client: it does not know the key type ssh-mldsa44-ed25519, which needs OpenSSH 10.6 or later";
const UNREAD_TEXT =
  "Unsupported ssh client: its key types could not be read; the key type ssh-mldsa44-ed25519 needs OpenSSH 10.6 or later";

describe("refuseClientWithoutKeyType", () => {
  const listed = vi.mocked(execFile);

  beforeEach(() => {
    listed.mockReset();
  });

  it("a client that lists the hybrid type passes", async () => {
    listed.mockImplementation(answerSshList(HYBRID_TYPES));

    await expect(refuseClientWithoutKeyType(ssh, [], HYBRID_TYPE, false)).resolves.toBeUndefined();
    expect(listed).toHaveBeenCalledTimes(1);
  });

  it.each<[string, string, readonly string[] | null, string]>([
    ["lists the older types alone", "not knowing the type", OLDER_TYPES, LACKS_TEXT],
    [
      "lists the type's certificate alone",
      "not knowing the type",
      [...OLDER_TYPES, `${HYBRID_TYPE}-cert`],
      LACKS_TEXT,
    ],
    [
      "lists the type's experimental name",
      "not knowing the type",
      [...OLDER_TYPES, `${HYBRID_TYPE}@openssh.com`],
      LACKS_TEXT,
    ],
    ["fails", "a list that could not be read", null, UNREAD_TEXT],
    ["answers nothing", "a list that could not be read", [], UNREAD_TEXT],
    ["answers a blank line", "a list that could not be read", [""], UNREAD_TEXT],
  ])("a client that %s is refused for %s", async (_what, _reason, list, text) => {
    listed.mockImplementation(answerSshList(list));

    const err = await expectVaultError(
      () => refuseClientWithoutKeyType(ssh, [], HYBRID_TYPE, false),
      ErrorCode.SSH_CLIENT_UNSUPPORTED,
    );

    expect(err.message).toBe(text);
    expect(err.details).toBeUndefined();
  });

  it("no client at all is refused as one whose list cannot be read", async () => {
    const err = await expectVaultError(
      () => refuseClientWithoutKeyType(null, [], HYBRID_TYPE, false),
      ErrorCode.SSH_CLIENT_UNSUPPORTED,
    );

    expect(err.message).toBe(UNREAD_TEXT);
    expect(listed).toHaveBeenCalledTimes(0);
  });

  it.each(OLDER_TYPES)("asks nothing for a key of the type %s, a client or none", async (type) => {
    listed.mockImplementation(answerSshList(null));

    await expect(refuseClientWithoutKeyType(ssh, [], type, false)).resolves.toBeUndefined();
    await expect(refuseClientWithoutKeyType(null, [], type, false)).resolves.toBeUndefined();
    expect(listed).toHaveBeenCalledTimes(0);
  });

  describe.each<[string, string | null]>([
    ["a key of another type", "ssh-ed25519"],
    ["a key not read yet", null],
  ])("%s, the pins hybrid keys alone", (_what, keyType) => {
    it("a client whose list lacks the type is refused for not knowing it", async () => {
      listed.mockImplementation(answerSshList(OLDER_TYPES));

      const err = await expectVaultError(
        () => refuseClientWithoutKeyType(ssh, [], keyType, true),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(err.message).toBe(LACKS_TEXT);
      expect(listed).toHaveBeenCalledTimes(1);
    });

    it.each<[string, readonly string[] | null]>([
      ["lists the type", HYBRID_TYPES],
      ["fails", null],
      ["answers nothing", []],
    ])("a client that %s passes", async (_client, list) => {
      listed.mockImplementation(answerSshList(list));

      await expect(refuseClientWithoutKeyType(ssh, [], keyType, true)).resolves.toBeUndefined();
      expect(listed).toHaveBeenCalledTimes(1);
    });

    it("no client at all passes, nobody asked", async () => {
      await expect(refuseClientWithoutKeyType(null, [], keyType, true)).resolves.toBeUndefined();
      expect(listed).toHaveBeenCalledTimes(0);
    });
  });

  it.each<[HybridListing, string | undefined, string | undefined]>([
    ["listed", undefined, undefined],
    ["lacking", LACKS_TEXT, LACKS_TEXT],
    ["unread", UNREAD_TEXT, undefined],
  ])(
    "a reading handed in, %s, is judged and the client not asked again: a hybrid key, then the pins alone",
    async (reading, forTheKey, forThePins) => {
      const told = async (keyType: string, hybridPins: boolean) =>
        refuseClientWithoutKeyType(ssh, [], keyType, hybridPins, reading).then(
          () => undefined,
          (err: unknown) => (err as VaultError).message,
        );

      expect(await told(HYBRID_TYPE, false)).toBe(forTheKey);
      expect(await told("ssh-ed25519", true)).toBe(forThePins);
      expect(await told("ssh-ed25519", false)).toBeUndefined();
      expect(listed).toHaveBeenCalledTimes(0);
    },
  );
});

const KEY = "secret://k";
const SLOT = "secret://bot-token";
const HOST = "h1.example";
const ALLOWED = "HARPOC_TEST_KEY_ALLOWED";
const POSTURE = { network_isolation: false, fs_isolation: false };
const TARGETS: InjectionPolicyInput = {
  command_allowlist: ["ssh", "sftp", "git"],
  host_allowlist: [HOST],
};
/** The render's row on its key at a refusal ahead of the decrypts. */
const RENDER_TARGET = {
  context: "sftp",
  operation: "render",
  entry: ENTRY_ONE.name,
  host: HOST,
  port: 22,
  user: "deploy",
  remote_path: ENTRY_ONE.path,
};
const RENDER_ROW = { ...RENDER_TARGET, ...POSTURE };

interface AgentUse {
  use: string;
  action: UseSecretAction;
  policy: InjectionPolicyInput;
  /** The key's row at a refusal behind the agent's start. */
  row: Record<string, unknown>;
}

const RENDER: AgentUse = {
  use: "the sftp render",
  action: unparsed({ type: "sftp", operation: "render", entry: ENTRY_ONE.name }),
  policy: keyPolicy([ENTRY_ONE]),
  row: { ...RENDER_ROW, slots: [SLOT], written: "no" },
};

const SFTP: AgentUse = {
  use: "sftp",
  action: { type: "sftp", host: HOST, user: "deploy", operation: "list", remote_path: "/srv" },
  policy: TARGETS,
  row: {
    context: "sftp",
    host: HOST,
    operation: "list",
    port: null,
    remote_path: "/srv",
    local_path: null,
    ...POSTURE,
  },
};
const USES: AgentUse[] = [
  {
    use: "ssh",
    action: { type: "ssh", host: HOST, user: "deploy", command: "whoami" },
    policy: TARGETS,
    row: { context: "ssh", host: HOST, user: "deploy" },
  },
  SFTP,
  {
    use: "git over ssh",
    action: { type: "git", operation: "ls-remote", repository: `git@${HOST}:org/repo.git` },
    policy: TARGETS,
    row: { context: "git", operation: "ls-remote", host: HOST },
  },
  RENDER,
];

// Stand-ins for the binaries: the resolver asks for a file, and each seam that would run one is mocked.
describe("the uses of the ephemeral agent and a client that does not know the key's type", () => {
  const EXE = process.platform === "win32" ? ".exe" : "";
  const listed = vi.mocked(execFile);
  let engine: VaultEngine;
  let ids: Record<string, string>;
  let client: string;
  let types: readonly string[] | null;
  let agents: EphemeralSshAgent[];
  /** What happened, in order: the agent's start, each list asked for, the identity file, each spawn. */
  let steps: string[];
  let signals: (AbortSignal | undefined)[];

  async function arrange(
    { policy }: AgentUse,
    fixture: string,
    overrides: InjectionPolicyInput = {},
    hostKeys?: readonly string[],
  ): Promise<void> {
    const entry = hostKeys === undefined ? ENTRY_ONE : { ...ENTRY_ONE, host_keys: [...hostKeys] };
    const pins = hostKeys ?? ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"];
    ids = {
      [KEY]: await makeApiKey(engine, "k", readSshFixture(fixture)),
      [SLOT]: await makeApiKey(engine, "bot-token", randomBytes(18).toString("hex")),
    };
    await engine.setInjectionPolicy(SLOT, {
      render: { entries: [], approvals: [approval(ids[KEY] as string, entry)] },
    });
    await engine.setConnectionConfig(KEY, {
      ssh: { known_hosts: pins.map((key) => `${HOST} ${key}`) },
    });
    const { entries } = policy.render ?? {};
    await engine.setInjectionPolicy(KEY, {
      ...policy,
      ...(entries === undefined ? {} : { render: { entries: [entry], approvals: [] } }),
      ...overrides,
    });
  }

  const rows = (handle: string) =>
    secretUseRows(engine, ids[handle] as string).map(({ success, detail }) => ({
      success,
      detail,
    }));

  beforeEach(async () => {
    vi.stubEnv(ALLOWED, "allowed");
    vi.stubEnv("HARPOC_TEST_KEY_AMBIENT", "ambient");
    client = join(dir, "client");
    for (const name of ["other", "client", "vault"]) mkdirSync(join(dir, name));
    for (const file of ["ssh", "sftp", "git"]) writeFileSync(join(client, `${file}${EXE}`), "");
    vi.stubEnv("PATH", client);

    steps = [];
    agents = [];
    signals = [];
    types = HYBRID_TYPES;
    listed.mockReset();
    listed.mockImplementation(((...call: Parameters<typeof execFile>) => {
      const [, args] = call as unknown as [string, string[]];
      steps.push(`ssh ${args.join(" ")}`);
      return answerSshList(args[1] === "kex" ? PQ_LIST : types)(...call);
    }) as typeof execFile);
    const start = EphemeralSshAgent.start.bind(EphemeralSshAgent);
    vi.spyOn(EphemeralSshAgent, "start").mockImplementation(async (pem) => {
      const agent = await start(pem);
      agents.push(agent);
      steps.push("agent");
      return agent;
    });
    vi.mocked(writeIdentityFile).mockImplementation((line) => {
      steps.push("identity");
      return realWriteIdentityFile(line);
    });
    const ended = { ...OK_STEP, exit_code: 255 };
    vi.mocked(spawnCaptured).mockImplementation((_command, _args, options) => {
      steps.push("spawn");
      signals.push(options.signal);
      return Promise.resolve(ended);
    });
    vi.mocked(spawnDuplex).mockImplementation(() => {
      steps.push("spawn");
      const child: DuplexChild = {
        write: (chunk) => {
          chunk.fill(0);
          return Promise.resolve();
        },
        onData: () => undefined,
        end: () => undefined,
        abort: () => undefined,
        settled: Promise.resolve(ended),
      };
      return Promise.resolve(child);
    });

    engine = new VaultEngine({
      dbPath: join(dir, "vault", "test.vault.db"),
      sessionPath: join(dir, "vault", "session.json"),
    });
    await engine.initVault("password");
    const seams = internals<{ sftpRender: SftpRenderSeam }>(engine);
    // The version's floor is no matter of these rows.
    seams.sftpRender = { ...seams.sftpRender, refuseOldClient: () => Promise.resolve() };
  });

  afterEach(async () => {
    listed.mockReset();
    vi.mocked(spawnCaptured).mockReset();
    vi.mocked(spawnDuplex).mockReset();
    vi.mocked(writeIdentityFile).mockReset();
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    await engine.destroy();
  });

  it.each(USES)(
    "$use: a hybrid key and a client whose list lacks its type: refused behind the agent's start, no identity file, no spawn, one failed row",
    async (use) => {
      await arrange(use, "mldsa44_ed25519_openssh");
      types = OLDER_TYPES;

      const err = await expectVaultError(
        () => engine.useSecret(KEY, use.action),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(err.message).toBe(LACKS_TEXT);
      expect(steps).toEqual(["agent", "ssh -Q key"]);
      expect(rows(KEY)).toStrictEqual([
        { success: false, detail: { ...use.row, error: ErrorCode.SSH_CLIENT_UNSUPPORTED } },
      ]);
      expect(await agentSocketAccepts((agents[0] as EphemeralSshAgent).authSock)).toBe(false);
    },
  );

  it.each(USES)(
    "$use: a hybrid key and a client whose list cannot be read: refused in words of its own, no spawn",
    async (use) => {
      await arrange(use, "mldsa44_ed25519_openssh");
      types = null;

      const err = await expectVaultError(
        () => engine.useSecret(KEY, use.action),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(err.message).toBe(UNREAD_TEXT);
      expect(steps).toEqual(["agent", "ssh -Q key"]);
    },
  );

  it("the render's slot has its row too, without the client's error", async () => {
    const render = USES.at(-1) as AgentUse;
    await arrange(render, "mldsa44_ed25519_openssh");
    types = OLDER_TYPES;

    await expectVaultError(
      () => engine.useSecret(KEY, render.action),
      ErrorCode.SSH_CLIENT_UNSUPPORTED,
    );

    expect(rows(SLOT)).toStrictEqual([{ success: false, detail: { ...RENDER_ROW, key: KEY } }]);
  });

  it.each(USES)(
    "$use: under pq_key_exchange the client's exchanges are asked first, and the refusal's row is flagged",
    async (use) => {
      await arrange(use, "mldsa44_ed25519_openssh", { pq_key_exchange: true });
      types = OLDER_TYPES;

      await expectVaultError(
        () => engine.useSecret(KEY, use.action),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(steps).toEqual(["ssh -Q kex", "agent", "ssh -Q key"]);
      expect(rows(KEY)).toStrictEqual([
        {
          success: false,
          detail: { ...use.row, error: ErrorCode.SSH_CLIENT_UNSUPPORTED, pq_key_exchange: true },
        },
      ]);
    },
  );

  it.each(USES)(
    "$use: a hybrid key and a client that lists its type: asked once, in the use's environment, ahead of the identity file and the spawn",
    async (use) => {
      await arrange(use, "mldsa44_ed25519_openssh", { env_allowlist: [ALLOWED] });

      await engine.useSecret(KEY, use.action).catch(() => undefined);

      expect(steps).toEqual(["agent", "ssh -Q key", "identity", "spawn"]);
      expect((agents[0] as EphemeralSshAgent).keyType).toBe(HYBRID_TYPE);
      expect(sshListCalls(listed)).toEqual([
        {
          file: join(client, `ssh${EXE}`),
          args: ["-Q", "key"],
          env: [...Object.keys(baseSshEnv([])), ALLOWED].sort(),
          shell: false,
          timeout: 10_000,
        },
      ]);
    },
  );

  it.each(USES)("$use: with an Ed25519 key ssh -Q key is not run", async (use) => {
    await arrange(use, "ed25519_openssh");
    types = null;

    await engine.useSecret(KEY, use.action).catch(() => undefined);

    expect(steps).toEqual(["agent", "identity", "spawn"]);
    expect(listed).toHaveBeenCalledTimes(0);
  });

  it("sftp: asks the ssh beside the sftp it runs, not the PATH's first, and hands sftp that one", async () => {
    writeFileSync(join(dir, "other", `ssh${EXE}`), "");
    vi.stubEnv("PATH", [join(dir, "other"), client].join(delimiter));
    await arrange(SFTP, "mldsa44_ed25519_openssh");

    await engine.useSecret(KEY, SFTP.action).catch(() => undefined);

    const beside = join(client, `ssh${EXE}`);
    expect(sshListCalls(listed).map(({ file }) => file)).toEqual([beside]);
    const [command, args] = vi.mocked(spawnCaptured).mock.calls[0] as [string, string[], unknown];
    expect(command).toBe(join(client, `sftp${EXE}`));
    expect(args.filter((_word, i) => args[i - 1] === "-S")).toEqual([beside]);
  });

  it("sftp: a hybrid key where no ssh stands beside the sftp is refused before the spawn, one failed row", async () => {
    rmSync(join(client, `ssh${EXE}`));
    writeFileSync(join(dir, "other", `ssh${EXE}`), "");
    vi.stubEnv("PATH", [join(dir, "other"), client].join(delimiter));
    await arrange(SFTP, "mldsa44_ed25519_openssh");

    const err = await expectVaultError(
      () => engine.useSecret(KEY, SFTP.action),
      ErrorCode.SSH_CLIENT_UNSUPPORTED,
    );

    expect(err.message).toBe(UNREAD_TEXT);
    expect(steps).toEqual(["agent"]);
    expect(rows(KEY)).toStrictEqual([
      { success: false, detail: { ...SFTP.row, error: ErrorCode.SSH_CLIENT_UNSUPPORTED } },
    ]);
  });

  it("sftp: with an Ed25519 key a missing ssh is no refusal", async () => {
    rmSync(join(client, `ssh${EXE}`));
    await arrange(SFTP, "ed25519_openssh");

    await engine.useSecret(KEY, SFTP.action).catch(() => undefined);

    expect(steps).toEqual(["agent", "identity", "spawn"]);
  });

  describe.each([
    { what: "a client that lists the type", list: HYBRID_TYPES },
    { what: "a client that does not", list: OLDER_TYPES },
  ])("a wipe that lands while the client is asked, $what", ({ list }) => {
    it.each(USES)(
      "$use: VAULT_LOCKED with the seal's one row, no child handed a live signal",
      async (use) => {
        await arrange(use, "mldsa44_ed25519_openssh");
        listed.mockImplementation(((...call: Parameters<typeof execFile>) => {
          void engine.lock().then(() => answerSshList(list)(...call));
        }) as typeof execFile);

        await expectVaultError(() => engine.useSecret(KEY, use.action), ErrorCode.VAULT_LOCKED);

        expect(vi.mocked(spawnDuplex)).toHaveBeenCalledTimes(0);
        expect(signals.every((signal) => signal?.aborted === true)).toBe(true);
        await engine.unlock("password");
        expect(rows(KEY).map(({ success, detail }) => [success, detail?.error])).toEqual([
          [false, ErrorCode.VAULT_LOCKED],
        ]);
      },
    );
  });

  // A client without the type passes over such a pin: the use would end as at a wrong host. The
  // render's pins are known ahead of its decrypts, the others' with their connection config behind.
  describe("the pins hybrid keys alone", () => {
    const ED25519 = "ed25519_openssh";
    const HYBRID = "mldsa44_ed25519_openssh";
    const asked = ({ use }: AgentUse) =>
      use === RENDER.use ? ["ssh -Q key", "agent"] : ["agent", "ssh -Q key"];
    const refusedAt = (use: AgentUse) =>
      use === RENDER ? ["ssh -Q key"] : ["agent", "ssh -Q key"];
    const refusedRow = (use: AgentUse) => (use === RENDER ? RENDER_TARGET : use.row);

    it.each(USES)(
      "$use: an Ed25519 key and a client whose list lacks the type: refused in the words for an old client, no identity file, no spawn, one failed row",
      async (use) => {
        await arrange(use, ED25519, {}, [KEY_HYBRID]);
        types = OLDER_TYPES;
        const { secretManager } = internals<{ secretManager: SecretManager }>(engine);
        const decrypts = vi.spyOn(secretManager, "getSecretValue");

        const err = await expectVaultError(
          () => engine.useSecret(KEY, use.action),
          ErrorCode.SSH_CLIENT_UNSUPPORTED,
        );

        expect(err.message).toBe(LACKS_TEXT);
        expect(steps).toEqual(refusedAt(use));
        expect(decrypts).toHaveBeenCalledTimes(use === RENDER ? 0 : 1);
        expect(rows(KEY)).toStrictEqual([
          {
            success: false,
            detail: { ...refusedRow(use), error: ErrorCode.SSH_CLIENT_UNSUPPORTED },
          },
        ]);
        expect(rows(SLOT)).toEqual([]);
        for (const { authSock } of agents) expect(await agentSocketAccepts(authSock)).toBe(false);
      },
    );

    it.each(USES)(
      "$use: under pq_key_exchange the client's exchanges are asked first, and the refusal's row is flagged",
      async (use) => {
        await arrange(use, ED25519, { pq_key_exchange: true }, [KEY_HYBRID]);
        types = OLDER_TYPES;

        await expectVaultError(
          () => engine.useSecret(KEY, use.action),
          ErrorCode.SSH_CLIENT_UNSUPPORTED,
        );

        expect(steps).toEqual(["ssh -Q kex", ...refusedAt(use)]);
        expect(rows(KEY)).toStrictEqual([
          {
            success: false,
            detail: {
              ...refusedRow(use),
              error: ErrorCode.SSH_CLIENT_UNSUPPORTED,
              pq_key_exchange: true,
            },
          },
        ]);
      },
    );

    it.each(
      USES.flatMap((use) =>
        [ED25519, HYBRID].flatMap((key) => [
          { ...use, key, client: "that lists the type", list: HYBRID_TYPES },
          ...(key === HYBRID
            ? []
            : [{ ...use, key, client: "whose list cannot be read", list: null }]),
        ]),
      ),
    )("$use: $key and a client $client: asked once, and the use goes on", async (use) => {
      await arrange(use, use.key, {}, [KEY_HYBRID]);
      types = use.list;

      await engine.useSecret(KEY, use.action).catch(() => undefined);

      expect(steps).toEqual([...asked(use), "identity", "spawn"]);
    });

    it.each(USES)(
      "$use: a hybrid key too and a client whose list cannot be read: asked once and refused for the key",
      async (use) => {
        await arrange(use, HYBRID, {}, [KEY_HYBRID]);
        types = null;

        const err = await expectVaultError(
          () => engine.useSecret(KEY, use.action),
          ErrorCode.SSH_CLIENT_UNSUPPORTED,
        );

        expect(err.message).toBe(UNREAD_TEXT);
        expect(steps).toEqual(asked(use));
        expect(rows(KEY)).toStrictEqual([
          { success: false, detail: { ...use.row, error: ErrorCode.SSH_CLIENT_UNSUPPORTED } },
        ]);
      },
    );

    it.each(USES)(
      "$use: a pin of another type beside the hybrid one: nobody is asked, and the use goes on",
      async (use) => {
        await arrange(use, ED25519, {}, [KEY_HYBRID, HOST_KEY]);
        types = OLDER_TYPES;

        await engine.useSecret(KEY, use.action).catch(() => undefined);

        expect(steps).toEqual(["agent", "identity", "spawn"]);
      },
    );

    it("sftp: where no ssh stands beside the sftp nobody is asked, and the use goes on", async () => {
      rmSync(join(client, `ssh${EXE}`));
      writeFileSync(join(dir, "other", `ssh${EXE}`), "");
      vi.stubEnv("PATH", [join(dir, "other"), client].join(delimiter));
      await arrange(SFTP, ED25519, {}, [KEY_HYBRID]);
      types = OLDER_TYPES;

      await engine.useSecret(KEY, SFTP.action).catch(() => undefined);

      expect(steps).toEqual(["agent", "identity", "spawn"]);
    });

    it("the render: a lock that lands while the client is asked: VAULT_LOCKED with no row, nothing decrypted", async () => {
      await arrange(RENDER, ED25519, {}, [KEY_HYBRID]);
      const { secretManager } = internals<{ secretManager: SecretManager }>(engine);
      const decrypts = vi.spyOn(secretManager, "getSecretValue");
      listed.mockImplementation(((...call: Parameters<typeof execFile>) => {
        void engine.lock().then(() => answerSshList(HYBRID_TYPES)(...call));
      }) as typeof execFile);

      await expectVaultError(() => engine.useSecret(KEY, RENDER.action), ErrorCode.VAULT_LOCKED);

      expect(decrypts).toHaveBeenCalledTimes(0);
      expect(agents).toHaveLength(0);
      await engine.unlock("password");
      expect(rows(KEY)).toEqual([]);
    });

    const git = (repository: string): UseSecretAction => ({
      type: "git",
      operation: "ls-remote",
      repository,
    });
    const at = (port: number): string => `[${HOST}]:${String(port)}`;
    const ssh = { type: "ssh", host: HOST, user: "deploy", command: "whoami" } as const;

    it.each<[string, UseSecretAction, string, string]>([
      ["ssh without a port", ssh, HOST, at(2222)],
      ["ssh at port 22", { ...ssh, port: 22 }, HOST, at(2222)],
      ["ssh at another port", { ...ssh, port: 2222 }, at(2222), at(2022)],
      ["sftp at another port", unparsed({ ...SFTP.action, port: 2222 }), at(2222), at(2022)],
      ["an scp address", git(`git@${HOST}:org/repo.git`), HOST, at(2222)],
      ["a bracketed scp address", git(`[git@${HOST}:2222]:org/repo.git`), at(2222), at(22)],
      ["an ssh:// address", git(`ssh://git@${HOST}/org/repo.git`), HOST, at(2222)],
      ["one with a port", git(`ssh://git@${HOST}:2222/org/re%20po.git`), at(2222), at(22)],
      ["one without a user", git(`ssh://${HOST}:2222/org/repo.git`), at(2222), at(22)],
    ])(
      "%s: refused for a hybrid pin of its host and port, another port's pin aside, and not for one that names it otherwise",
      async (_what, action, pinned, aside) => {
        const use = { ...(USES[0] as AgentUse), action };
        types = OLDER_TYPES;
        await arrange(use, ED25519);
        await engine.setConnectionConfig(KEY, {
          ssh: { known_hosts: [`${pinned} ${KEY_HYBRID}`, `${aside} ${HOST_KEY}`] },
        });

        await expectVaultError(
          () => engine.useSecret(KEY, action),
          ErrorCode.SSH_CLIENT_UNSUPPORTED,
        );

        expect(steps).toEqual(["agent", "ssh -Q key"]);
        steps.length = 0;
        await engine.setConnectionConfig(KEY, {
          ssh: { known_hosts: [`${pinned} ${KEY_HYBRID}`, `${pinned} ${HOST_KEY}`] },
        });

        await engine.useSecret(KEY, action).catch(() => undefined);

        expect(steps).toEqual(["agent", "identity", "spawn"]);
      },
    );

    // git hands ssh the port behind the `#`, and the host and port in the brackets behind an `@`.
    it.each([
      `ssh://git@${HOST}#@other.example:2222/p`,
      `ssh://git@${HOST}/x@[${HOST}:2222]/p`,
      `ssh://git@${HOST}/x%40%5B${HOST}:2222%5D/p`,
      `ssh://git:@${HOST}:22/p`,
      `git@${HOST}:x@[${HOST}:2222]:p`,
      `[git@${HOST}:x@${HOST}]:p`,
    ])(
      "git: %s, of which git may read another port: nobody is asked, and the use goes on",
      async (repository) => {
        await arrange(USES[0] as AgentUse, ED25519, {}, [KEY_HYBRID]);
        types = OLDER_TYPES;

        await engine.useSecret(KEY, git(repository)).catch(() => undefined);

        expect(steps).toEqual(["agent", "identity", "spawn"]);
      },
    );
  });

  // It signs with no agent, so its judgement asks the client, before its password is decrypted.
  describe("the ssh bootstrap that installs such a key", () => {
    const PW = "secret://pw";
    const ROW = { ...B0, key_fingerprint: FP_HYBRID };
    const HYBRID_BOOT: UseSecretAction = { ...BOOT, public_key: KEY_HYBRID };
    /** What the vault writes into the bootstrap's own child alone. */
    const HELPER_VARIABLES = [
      "HARPOC_SSH_PASSWORD",
      "HARPOC_SSH_PROMPT",
      "HARPOC_SSH_WORD",
      "SSH_ASKPASS",
      "SSH_ASKPASS_REQUIRE",
    ];
    let password: string;
    let id: string;

    const seams = () =>
      internals<{
        sshBootstrap: SshBootstrapSeam;
        bootstrapHolds: Map<string, string>;
        secretManager: SecretManager;
      }>(engine);
    const setPolicy = (overrides: InjectionPolicyInput = {}) =>
      engine.setInjectionPolicy(PW, {
        command_allowlist: ["ssh"],
        ssh_bootstrap: { ...BLOCK, install_keys: [KEY_HYBRID, HOST_KEY] },
        ...overrides,
      });
    const pwRows = () =>
      secretUseRows(engine, id).map(({ success, detail }) => ({ success, detail }));

    beforeEach(async () => {
      password = randomBytes(18).toString("base64url");
      id = await makeApiKey(engine, "pw", password);
      await setPolicy();
      seams().sshBootstrap = {
        ...seams().sshBootstrap,
        refuseVaultHost: () => undefined,
        refuseOldClient: () => Promise.resolve(),
      };
    });

    it.each<[string, readonly string[] | null, string]>([
      ["whose list lacks the type", OLDER_TYPES, LACKS_TEXT],
      ["whose list cannot be read", null, UNREAD_TEXT],
    ])(
      "a client %s: refused before the decrypt and the spawn, one failed row, no mark, the password secret stays",
      async (_client, list, text) => {
        types = list;
        const decrypts = vi.spyOn(seams().secretManager, "getSecretValue");

        const err = await expectVaultError(
          () => engine.useSecret(PW, HYBRID_BOOT),
          ErrorCode.SSH_CLIENT_UNSUPPORTED,
        );

        expect(err.message).toBe(text);
        expect(err.details).toBeUndefined();
        expect(steps).toEqual(["ssh -Q key"]);
        expect(vi.mocked(spawnCaptured)).toHaveBeenCalledTimes(0);
        expect(decrypts).toHaveBeenCalledTimes(0);
        expect(pwRows()).toStrictEqual([
          { success: false, detail: { ...ROW, error: ErrorCode.SSH_CLIENT_UNSUPPORTED } },
        ]);
        expect(storeOf(engine).readBootstrapMark(id)).toBeUndefined();
        expect(seams().bootstrapHolds.size).toBe(0);
        expect(storeOf(engine).getSecret(id)?.status).toBe(SecretStatus.ACTIVE);
        const kept = Buffer.from(await engine.getSecretValue(PW)).toString("utf8");
        expect(kept === password).toBe(true);
      },
    );

    it("a client that lists the type: asked once, the binary and the environment of the bootstrap's own ssh without the password, then the key is installed", async () => {
      await setPolicy({ env_allowlist: [ALLOWED] });
      const children: { command: string; env: Record<string, string> }[] = [];
      vi.mocked(spawnCaptured).mockImplementationOnce((command, _args, options) => {
        steps.push("spawn");
        children.push({ command, env: { ...options.env } });
        const frame = (options.stdin as Buffer).toString("utf8").split(" ")[1] as string;
        return Promise.resolve({
          ...OK_STEP,
          stdout: `\nharpoc-bootstrap-v1 ${frame} not_asked installed\n`,
        });
      });

      await expect(engine.useSecret(PW, HYBRID_BOOT)).resolves.toStrictEqual({
        type: "ssh_bootstrap",
        key: "installed",
        sudoers: "not_asked",
      });

      expect(steps).toEqual(["ssh -Q key", "spawn"]);
      const child = children[0] as (typeof children)[number];
      expect(Object.keys(child.env)).toEqual(expect.arrayContaining(HELPER_VARIABLES));
      expect(child.command).toBe(join(client, `ssh${EXE}`));
      expect(sshListCalls(listed)).toEqual([
        {
          file: child.command,
          args: ["-Q", "key"],
          env: Object.keys(child.env)
            .filter((name) => !HELPER_VARIABLES.includes(name))
            .sort(),
          shell: false,
          timeout: 10_000,
        },
      ]);
      expect(Object.keys(child.env)).toContain(ALLOWED);
    });

    it("an Ed25519 key: ssh -Q key is not run and the bootstrap goes on", async () => {
      types = null;

      await engine.useSecret(PW, { ...BOOT, public_key: HOST_KEY }).catch(() => undefined);

      expect(steps).toEqual(["spawn"]);
      expect(listed).toHaveBeenCalledTimes(0);
      expect(pwRows()).toHaveLength(2);
      expect(pwRows().every(({ detail }) => detail?.key_fingerprint === FP_HOST)).toBe(true);
    });

    describe("an Ed25519 key to install", () => {
      const ACTION: UseSecretAction = { ...BOOT, public_key: HOST_KEY };
      const pinTo = (host_keys: string[]) =>
        setPolicy({ ssh_bootstrap: { ...BLOCK, host_keys, install_keys: [HOST_KEY] } });

      it("the host keys hybrid alone and a client whose list lacks the type: refused before the decrypt and the spawn, one failed row, no mark, the password secret stays", async () => {
        await pinTo([KEY_HYBRID]);
        types = OLDER_TYPES;
        const decrypts = vi.spyOn(seams().secretManager, "getSecretValue");

        const err = await expectVaultError(
          () => engine.useSecret(PW, ACTION),
          ErrorCode.SSH_CLIENT_UNSUPPORTED,
        );

        expect(err.message).toBe(LACKS_TEXT);
        expect(steps).toEqual(["ssh -Q key"]);
        expect(decrypts).toHaveBeenCalledTimes(0);
        expect(pwRows()).toStrictEqual([
          {
            success: false,
            detail: {
              ...B0,
              key_fingerprint: FP_HOST,
              error: ErrorCode.SSH_CLIENT_UNSUPPORTED,
            },
          },
        ]);
        expect(storeOf(engine).readBootstrapMark(id)).toBeUndefined();
        expect(storeOf(engine).getSecret(id)?.status).toBe(SecretStatus.ACTIVE);
      });

      it.each<[string, readonly string[] | null]>([
        ["that lists the type", HYBRID_TYPES],
        ["whose list cannot be read", null],
      ])(
        "the host keys hybrid alone and a client %s: asked once, and the bootstrap goes on",
        async (_client, list) => {
          await pinTo([KEY_HYBRID]);
          types = list;

          await engine.useSecret(PW, ACTION).catch(() => undefined);

          expect(steps).toEqual(["ssh -Q key", "spawn"]);
        },
      );

      it("a host key of another type beside the hybrid one: nobody is asked, and the bootstrap goes on", async () => {
        await pinTo([KEY_HYBRID, HOST_KEY]);
        types = OLDER_TYPES;

        await engine.useSecret(PW, ACTION).catch(() => undefined);

        expect(steps).toEqual(["spawn"]);
      });
    });

    it("a client below the version floor is refused for that, its list not read", async () => {
      types = OLDER_TYPES;
      const floor = VaultError.sshClientBelowFloor("8.3", "8.4");
      seams().sshBootstrap.refuseOldClient = () => Promise.reject(floor);

      const err = await expectVaultError(
        () => engine.useSecret(PW, HYBRID_BOOT),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(err.message).toBe(floor.message);
      expect(steps).toEqual([]);
    });

    it("under pq_key_exchange the client's exchanges are asked first, and the refusal's row is flagged", async () => {
      await setPolicy({ pq_key_exchange: true });
      types = OLDER_TYPES;

      await expectVaultError(
        () => engine.useSecret(PW, HYBRID_BOOT),
        ErrorCode.SSH_CLIENT_UNSUPPORTED,
      );

      expect(steps).toEqual(["ssh -Q kex", "ssh -Q key"]);
      expect(pwRows()).toStrictEqual([
        {
          success: false,
          detail: { ...ROW, error: ErrorCode.SSH_CLIENT_UNSUPPORTED, pq_key_exchange: true },
        },
      ]);
    });

    it.each<[string, readonly string[]]>([
      ["lists the type", HYBRID_TYPES],
      ["does not", OLDER_TYPES],
    ])(
      "a lock that lands while the client is asked, one that %s: VAULT_LOCKED with no row, nothing decrypted, nothing spawned",
      async (_client, list) => {
        const decrypts = vi.spyOn(seams().secretManager, "getSecretValue");
        listed.mockImplementation(((...call: Parameters<typeof execFile>) => {
          void engine.lock().then(() => answerSshList(list)(...call));
        }) as typeof execFile);

        await expectVaultError(() => engine.useSecret(PW, HYBRID_BOOT), ErrorCode.VAULT_LOCKED);

        expect(decrypts).toHaveBeenCalledTimes(0);
        expect(vi.mocked(spawnCaptured)).toHaveBeenCalledTimes(0);
        await engine.unlock("password");
        expect(pwRows()).toEqual([]);
      },
    );
  });
});
