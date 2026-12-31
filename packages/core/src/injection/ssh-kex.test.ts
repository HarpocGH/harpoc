import { execFile } from "node:child_process";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  answerSshList,
  CLASSICAL_LIST,
  COUNTED_LISTS,
  KEX_NAME_UNKNOWN,
  KEX_NOT_AGREED,
  kexNameUnknown,
  kexOption,
  PQ_KEX,
  PQ_KEX_P256,
  PQ_KEX_P384,
  PQ_LIST,
  SERVER_OFFER,
  sshListCalls,
} from "./__fixtures__/ssh-kex.js";
import type { SshPqKex } from "./ssh-common.js";
import {
  baseSshEnv,
  kexRefusalOf,
  SSH_PQ_KEX,
  sshHardeningArgs,
  sshPasswordLoginArgs,
  sshSftpSubsystemArgs,
} from "./ssh-common.js";
import { readSshList, refuseClientWithoutPqKex } from "./ssh-common-version.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFile: vi.fn(actual.execFile) };
});

const { execFile: realExecFile } =
  await vi.importActual<typeof import("node:child_process")>("node:child_process");

const SSH = "/usr/bin/ssh";
const KNOWN_HOSTS = {
  file: "/t/harpoc-ssh-x/known_hosts",
  globalFile: "/t/harpoc-ssh-x/global_known_hosts",
};
const IDENTITY = "/t/harpoc-ssh-id-x/identity.pub";
const CLIENT_TEXT =
  "A post-quantum key exchange is required, and the ssh client lists none of those that count: mlkem768x25519-sha256 (OpenSSH 9.9 or later), mlkem768nistp256-sha256, mlkem1024nistp384-sha384";
const SERVER_TEXT = "A post-quantum key exchange is required, and the server did not agree to one";

const asked = vi.mocked(execFile);

beforeEach(() => {
  asked.mockReset();
});

describe("the ssh options under pq_key_exchange", () => {
  const BUILDERS: [string, (pqKex: readonly SshPqKex[] | null) => string[]][] = [
    ["sshHardeningArgs", (pqKex) => sshHardeningArgs(KNOWN_HOSTS, IDENTITY, 15, pqKex)],
    ["sshPasswordLoginArgs", (pqKex) => sshPasswordLoginArgs(KNOWN_HOSTS, 15, pqKex)],
    ["sshSftpSubsystemArgs", (pqKex) => sshSftpSubsystemArgs(KNOWN_HOSTS, IDENTITY, 15, pqKex)],
  ];

  it.each(BUILDERS)(
    "-o KexAlgorithms=<the names handed, in their order> stands right behind -F none, and only with the field: %s",
    (_name, build) => {
      const without = build(null);

      for (const { names } of COUNTED_LISTS) {
        expect(build(names)).toEqual(["-F", "none", ...kexOption(names), ...without.slice(2)]);
      }
      expect(without.filter((word) => /kex/i.test(word))).toEqual([]);
    },
  );

  it.each(BUILDERS)(
    "an empty list leaves the option without a value, which ssh refuses before it connects, never no option: %s",
    (_name, build) => {
      expect(build([]).slice(0, 5)).toEqual(["-F", "none", "-o", "KexAlgorithms=", "-o"]);
    },
  );

  it("counted are the three hybrids with ML-KEM, in the vault's order, and the refusal of a client without them names each", () => {
    expect(SSH_PQ_KEX).toEqual([PQ_KEX, PQ_KEX_P256, PQ_KEX_P384]);
    const { message } = VaultError.pqKeyExchangeRequired("ssh-client");
    expect(SSH_PQ_KEX.filter((name) => !message.includes(name))).toEqual([]);
  });

  it("by its type an option builder takes counted names alone, no boolean, and is not called without them", () => {
    const refusedByType = [
      // @ts-expect-error a name that is not counted
      () => sshHardeningArgs(KNOWN_HOSTS, IDENTITY, 15, ["sntrup761x25519-sha512"]),
      // @ts-expect-error a boolean names no exchange
      () => sshHardeningArgs(KNOWN_HOSTS, IDENTITY, 15, true),
      // @ts-expect-error the parameter is required
      () => sshHardeningArgs(KNOWN_HOSTS, IDENTITY, 15),
    ];
    expect(refusedByType).toHaveLength(3);
  });
});

describe("readSshList", () => {
  const ALLOWED = "HARPOC_TEST_KEX_ALLOWED";

  beforeEach(() => {
    vi.stubEnv(ALLOWED, "allowed");
    vi.stubEnv("HARPOC_TEST_KEX_AMBIENT", "ambient");
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it.each(["kex", "key"] as const)(
    "runs the client itself with -Q %s, no shell, the environment it is handed, a time limit",
    async (list) => {
      asked.mockImplementation(answerSshList(["a", "b"]));

      expect(await readSshList(SSH, list, { ONLY: "this" }, 1_234)).toEqual(new Set(["a", "b"]));

      expect(sshListCalls(asked)).toEqual([
        { file: SSH, args: ["-Q", list], env: ["ONLY"], shell: false, timeout: 1_234 },
      ]);
    },
  );

  it("reads lines that end in CR LF, and no empty name", async () => {
    asked.mockImplementation(answerSshList(["a\r", "b\r", "\r"]));

    expect(await readSshList(SSH, "kex", {})).toEqual(new Set(["a", "b"]));
  });

  it("a client that cannot be run at all is null, not a throw", async () => {
    asked.mockImplementation(realExecFile);

    expect(await readSshList("ssh\u0000", "kex", {})).toBeNull();
  });

  it("the check hands it the use's environment: the base one and the allowlisted names", async () => {
    asked.mockImplementation(answerSshList(PQ_LIST));

    await refuseClientWithoutPqKex(SSH, [ALLOWED]);

    expect(sshListCalls(asked)).toEqual([
      {
        file: SSH,
        args: ["-Q", "kex"],
        env: [...Object.keys(baseSshEnv([])), ALLOWED].sort(),
        shell: false,
        timeout: 10_000,
      },
    ]);
  });
});

describe("refuseClientWithoutPqKex", () => {
  it.each(COUNTED_LISTS)(
    "a client that lists $client passes, answered with the counted names of its list in the vault's order",
    async ({ list, names }) => {
      asked.mockImplementation(answerSshList(list));

      expect(await refuseClientWithoutPqKex(SSH, [])).toEqual(names);

      expect(asked).toHaveBeenCalledTimes(1);
    },
  );

  it.each<[string, readonly string[] | null]>([
    ["lists sntrup761 alone", [...CLASSICAL_LIST, "sntrup761x25519-sha512"]],
    ["lists ML-KEM without a curve alone", [...CLASSICAL_LIST, "mlkem768-sha256"]],
    ["lists a longer name alone", [...CLASSICAL_LIST, `${PQ_KEX}@openssh.com`]],
    ["lists no post-quantum exchange", CLASSICAL_LIST],
    ["fails", null],
    ["answers nothing", []],
  ])("a client that %s is refused ssh-client", async (_what, list) => {
    asked.mockImplementation(answerSshList(list));

    const err = await expectVaultError(
      () => refuseClientWithoutPqKex(SSH, []),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(err.message).toBe(CLIENT_TEXT);
    expect(err.details).toBeUndefined();
    expect(asked).toHaveBeenCalledTimes(1);
  });

  it("a name on the client's standard error is not on its list", async () => {
    asked.mockImplementation(((
      _file: string,
      _args: string[],
      _options: object,
      answer: (error: null, stdout: string, stderr: string) => void,
    ) => answer(null, "", `${PQ_KEX}\n`)) as unknown as typeof execFile);

    await expectVaultError(
      () => refuseClientWithoutPqKex(SSH, []),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
  });
});

describe("kexRefusalOf", () => {
  it.each<[string, string, "refused" | "ssh-client", string]>([
    ["a refused exchange", KEX_NOT_AGREED, "refused", SERVER_TEXT],
    [
      "a refused exchange, sftp's own line behind it",
      `${KEX_NOT_AGREED}Connection closed\r\n`,
      "refused",
      SERVER_TEXT,
    ],
    [
      "a refused exchange, git's own words behind it",
      `${KEX_NOT_AGREED}fatal: Could not read from remote repository.\n`,
      "refused",
      SERVER_TEXT,
    ],
    [
      "a refused exchange over IPv6",
      KEX_NOT_AGREED.replace("127.0.0.1", "2001:db8::1"),
      "refused",
      SERVER_TEXT,
    ],
    ["a name the client does not know", KEX_NAME_UNKNOWN, "ssh-client", CLIENT_TEXT],
    ["the second name unknown", kexNameUnknown(PQ_KEX_P256), "ssh-client", CLIENT_TEXT],
    ["the third name unknown", kexNameUnknown(PQ_KEX_P384), "ssh-client", CLIENT_TEXT],
    [
      "the second name unknown, the first beside it",
      kexNameUnknown(PQ_KEX_P256, `${PQ_KEX},${PQ_KEX_P256}`),
      "ssh-client",
      CLIENT_TEXT,
    ],
    [
      "the third name unknown, the first two beside it",
      kexNameUnknown(PQ_KEX_P384, `${PQ_KEX},${PQ_KEX_P256},${PQ_KEX_P384}`),
      "ssh-client",
      CLIENT_TEXT,
    ],
  ])("reads the recorded line, and hands on none of it: %s", (_what, stderr, reason, text) => {
    expect(kexRefusalOf(stderr)).toBe(reason);

    const err = VaultError.pqKeyExchangeRequired(kexRefusalOf(stderr) as "refused" | "ssh-client");
    expect(err.message).toBe(text);
    expect(err.message.includes(SERVER_OFFER)).toBe(false);
    expect(err.details).toBeUndefined();
  });

  it.each([
    ["nothing", ""],
    ["a closed connection", "Connection closed by 127.0.0.1 port 2203\r\n"],
    ["a dead host", "ssh: connect to host deploy.example.com port 22: Connection refused\r\n"],
    ["a refused key", "deploy@deploy.example.com: Permission denied (publickey).\r\n"],
    [
      "a refused host key type",
      "Unable to negotiate with 127.0.0.1 port 22: no matching host key type found. Their offer: ssh-rsa\r\n",
    ],
    [
      "a refused cipher",
      "Unable to negotiate with 127.0.0.1 port 22: no matching cipher found. Their offer: aes128-cbc\r\n",
    ],
    ["the line inside another", `remote: ${KEX_NOT_AGREED}`],
    ["the words alone", "no matching key exchange method found\n"],
    [
      "another name the client does not know",
      "Unsupported KEX algorithm \"no-such\"\r\ncommand-line line 0: Bad SSH2 KexAlgorithms 'no-such'.\r\n",
    ],
    ["sntrup761, which no option holds", kexNameUnknown("sntrup761x25519-sha512")],
    [
      "a list with a name that is not counted",
      kexNameUnknown("no-such", `${PQ_KEX},no-such,${PQ_KEX_P256}`),
    ],
    ["a longer name", kexNameUnknown(`${PQ_KEX}@openssh.com`)],
    ["a configuration file's line", "/etc/ssh/ssh_config line 3: Bad SSH2 KexAlgorithms 'x'.\r\n"],
  ])("%s is none", (_what, stderr) => {
    expect(kexRefusalOf(stderr)).toBeUndefined();
  });
});
