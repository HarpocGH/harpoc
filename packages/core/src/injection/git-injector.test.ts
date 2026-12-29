import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import type { ConnectionConfig, GitAction, InjectionPolicy } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import type { AuditLogger } from "../audit/audit-logger.js";
import { preferNativeSsh, resolveNativeSshClient } from "./__fixtures__/native-ssh-client.js";
import { resolveSupportedGit } from "./__fixtures__/supported-git.js";
import { servesRefStorage } from "./git-injector-local-steps.js";
import { readGitVersion } from "./git-injector-version.js";
import { GitInjector } from "./git-injector.js";
import { spawnCaptured } from "./spawn-captured.js";
import { copiesOf, expectVaultError } from "@harpoc/test-utils";

vi.mock("./git-injector-version.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./git-injector-version.js")>();
  return { ...actual, readGitVersion: vi.fn(actual.readGitVersion) };
});
vi.mock("./spawn-captured.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./spawn-captured.js")>();
  return { ...actual, spawnCaptured: vi.fn() };
});

const readVersion = vi.mocked(readGitVersion);
const spawnMock = vi.mocked(spawnCaptured);

// On Windows the ephemeral agent listens on a named pipe, which only the native
// Win32-OpenSSH client consumes through SSH_AUTH_SOCK; an MSYS build (the
// Git-bundled ssh a Git-Bash PATH resolves first) finds no agent and is refused
// before any spawn. The git injector resolves ssh for GIT_SSH_COMMAND against
// the process PATH, so the native directory has to lead there
// (ssh-live-auth.test.ts pins the same client for the same reason).
preferNativeSsh();

const GIT = resolveSupportedGit();
const SSH = resolveNativeSshClient("ssh");
// Skipped where no supported git resolves; the SSH case below also needs the native ssh client.
const describeGit = describe.skipIf(GIT === null);

const SECRET = new Uint8Array(Buffer.from("ghp_testtoken"));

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

function gitAction(overrides: Partial<GitAction> = {}): GitAction {
  return {
    type: "git",
    operation: "clone",
    repository: "https://github.com/user/repo.git",
    ...overrides,
  };
}

describe("GitInjector enforcement (no git binary required)", () => {
  const injector = new GitInjector(null);

  it.each(["ext::sh -c whoami", "file:///etc/passwd", "git+ssh://x/y"])(
    "rejects forbidden transport %s",
    async (repository) => {
      await expect(
        injector.executeWithSecret(gitAction({ repository }), SECRET, policy(), undefined),
      ).rejects.toMatchObject({ code: ErrorCode.GIT_UNSUPPORTED_TRANSPORT });
    },
  );

  it.each(["clone", "fetch", "ls-remote"] as const)(
    "refuses a %s of an scp-form repository whose user part holds a colon: git would contact the host before that colon, not the one the vault judges",
    async (operation) => {
      await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({ operation, repository: "evil.invalid:x@allowed.invalid:p" }),
            SECRET,
            policy({
              command_allowlist: GIT === null ? [] : [GIT],
              host_allowlist: ["allowed.invalid"],
            }),
            undefined,
          ),
        ErrorCode.GIT_UNSUPPORTED_TRANSPORT,
      );
    },
  );

  it.each([
    "-c",
    "--config",
    "--upload-pack=/x",
    "--receive-pack=/y",
    "--exec=/z",
    "--template=/tmp/evil",
    "--separate-git-dir=/tmp/evil",
  ])("rejects dangerous git argument %s", async (arg) => {
    await expect(
      injector.executeWithSecret(gitAction({ args: [arg] }), SECRET, policy(), undefined),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
  });

  // Git resolves any unambiguous prefix of a long option, so name matching
  // against the full option let `--templ=` reach --template (clone-time hook
  // execution) and `--conf=` reach --config. Verified against real git 2.51:
  // `git clone --templ=<dir>` installs hooks from <dir> and runs post-checkout.
  it.each([
    "--templ=/tmp/evil",
    "--templa=/tmp/evil",
    "--temp=/tmp/evil",
    "--conf=core.hooksPath=/tmp/evil",
    "--config-en=X=Y",
    "--upload-pa=/x",
    "--receive-pa=/y",
    "--exe=/z",
    "--separate-git-di=/tmp/evil",
    "--templ",
  ])("rejects the abbreviated form %s (git expands unambiguous prefixes)", async (arg) => {
    await expect(
      injector.executeWithSecret(gitAction({ args: [arg] }), SECRET, policy(), undefined),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
  });

  // Negative controls: the prefix rule must not swallow legitimate arguments
  // that merely share a leading substring with a denied option.
  it.each([
    ["--tags", "clone"],
    ["--depth=1", "clone"],
    ["--single-branch", "clone"],
    ["--no-set-upstream", "push"],
    ["--force", "push"],
    ["--rebase", "pull"],
    ["--exclude=x", "clone"],
  ] as const)("allows the legitimate argument %s on %s", async (arg, operation) => {
    // Passes the safety filter, so enforcement proceeds to the command allowlist
    // (deny-by-default here) rather than rejecting the argument itself.
    await expect(
      injector.executeWithSecret(
        gitAction({ operation: operation as GitAction["operation"], args: [arg] }),
        SECRET,
        policy(),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
  });

  it("rejects --template in its space-separated form (value arg alone is inert)", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({ args: ["--template", "/tmp/evil"] }),
        SECRET,
        policy(),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
  });

  it.each(["-u", "-u/tmp/evil"])("rejects the clone upload-pack shorthand %s", async (arg) => {
    await expect(
      injector.executeWithSecret(
        gitAction({ operation: "clone", args: [arg] }),
        SECRET,
        policy(),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
  });

  // A relayed push cannot record an upstream in the caller's
  // tree — git writes `[branch "<b>"]` into the relay's config instead, which
  // the after-check then reports as a failed push although the remote moved.
  // The flag is refused (cluster-aware, git's abbreviations included).
  describe("a push refuses -u / --set-upstream", () => {
    it.each(["-u", "--set-upstream", "--set-up", "-fu"])("refuses %s", async (arg) => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({
              operation: "push",
              repository: "git@github.com:org/repo.git",
              args: [arg],
              working_directory: "./wd",
            }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toContain("disallowed git argument");
    });

    it("control: push --force-with-lease and --no-set-upstream reach the allowlist", async () => {
      await expect(
        injector.executeWithSecret(
          gitAction({
            operation: "push",
            repository: "git@github.com:org/repo.git",
            args: ["--force-with-lease", "--no-set-upstream"],
            working_directory: "./wd",
          }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    });
  });

  // Git reads `-xyz` as -x -y -z until the first short option
  // that takes a value, so a denied letter inside a cluster is reached too.
  describe("a denied short option inside a cluster is refused", () => {
    it.each([
      { operation: "clone" as const, arg: "-4u" },
      { operation: "clone" as const, arg: "-4uprog" },
      { operation: "clone" as const, arg: "-qc" },
      { operation: "clone" as const, arg: "-qcfoo=bar" },
      { operation: "pull" as const, arg: "-vc" },
      { operation: "push" as const, arg: "-qu" },
    ])("refuses $operation $arg", async ({ operation, arg }) => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({ operation, args: [arg], working_directory: "./wd" }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toContain("disallowed git argument");
    });

    it.each([
      { operation: "clone" as const, arg: "-ofoo" },
      { operation: "clone" as const, arg: "-4q" },
      { operation: "clone" as const, arg: "-bcu" },
      { operation: "pull" as const, arg: "-oc" },
      { operation: "push" as const, arg: "-ou" },
    ])(
      "control: $operation $arg — the letter is the value of an earlier option — reaches the allowlist",
      async ({ operation, arg }) => {
        await expect(
          injector.executeWithSecret(
            gitAction({ operation, args: [arg], working_directory: "./wd" }),
            SECRET,
            policy(),
            undefined,
          ),
        ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
      },
    );
  });

  // --bundle-uri fetches an arbitrary URI the URL allowlist never saw.
  describe("a clone refuses --bundle-uri", () => {
    it.each(["--bundle-uri=https://8.8.8.8/b.bundle", "--bundle-uri", "--bundle=x"])(
      "refuses %s",
      async (arg) => {
        await expectVaultError(
          () =>
            injector.executeWithSecret(
              gitAction({ args: [arg], working_directory: "./checkout-dir" }),
              SECRET,
              policy(),
              undefined,
            ),
          ErrorCode.INVALID_GIT_CONFIG,
        );
      },
    );
  });

  // M6: a fetch's options reach its credential-free local step verbatim, an
  // ls-remote's its credential-bearing step; git's abbreviations measured on Git
  // for Windows 2.51 and git 2.39 (`--m` is `--multiple`, `--u` an ls-remote's
  // `--upload-pack`, `--prune` an option of its own beside `--prune-tags`).
  describe("the fetch and ls-remote tables", () => {
    const run = (operation: "fetch" | "ls-remote", args: string[]) =>
      injector.executeWithSecret(
        gitAction({
          operation,
          args,
          ...(operation === "fetch" ? { working_directory: "./wd" } : {}),
        }),
        SECRET,
        policy(),
        undefined,
      );

    it.each([
      ["fetch", "-u", "-u"],
      ["fetch", "-qu", "-u"],
      ["fetch", "-vu", "-u"],
      ["fetch", "-au", "-u"],
      ["fetch", "-fu", "-u"],
      ["fetch", "-nu", "-u"],
      ["fetch", "-pu", "-u"],
      ["fetch", "-Pu", "-u"],
      ["fetch", "-ku", "-u"],
      ["fetch", "-4u", "-u"],
      ["fetch", "-4uprog", "-u"],
      ["fetch", "-6u", "-u"],
      ["fetch", "--update-head-ok", "--update-head-ok"],
      ["fetch", "--update-h", "--update-head-ok"],
      ["fetch", "--update-", "--update-head-ok"],
      ["fetch", "-m", "-m"],
      ["fetch", "-tm", "-m"],
      ["fetch", "--multiple", "--multiple"],
      ["fetch", "--m", "--multiple"],
      ["fetch", "--all", "--all"],
      ["fetch", "--al", "--all"],
      ["fetch", "--stdin", "--stdin"],
      ["fetch", "--st", "--stdin"],
      ["fetch", "--refmap=+refs/heads/*:refs/heads/*", "--refmap"],
      ["fetch", "--refm=x", "--refmap"],
      ["fetch", "--ref", "--refmap"],
      ["fetch", "--set-upstream", "--set-upstream"],
      ["fetch", "--set", "--set-upstream"],
      ["fetch", "--filter=blob:none", "--filter"],
      ["fetch", "--fi=blob:none", "--filter"],
      ["fetch", "--upload-pack=/x", "--upload-pack"],
      ["fetch", "--upl=/x", "--upload-pack"],
      ["fetch", "--recurse-submodules", "--recurse-submodules"],
      ["fetch", "--recurse-submodules-default=yes", "--recurse-submodules"],
      ["fetch", "-c", "-c"],
      ["fetch", "-qcfoo=bar", "-c"],
      ["fetch", "--config-env=X=Y", "--config-env"],
      ["fetch", "--config-env=X", "--config-env"],
      ["ls-remote", "-u", "-u"],
      ["ls-remote", "-qu", "-u"],
      ["ls-remote", "-tu", "-u"],
      ["ls-remote", "-bu", "-u"],
      ["ls-remote", "-hu", "-u"],
      ["ls-remote", "--upload-pack=/x", "--upload-pack"],
      ["ls-remote", "--u=/x", "--upload-pack"],
      ["ls-remote", "--exec=/x", "--exec"],
      ["ls-remote", "--exe=/x", "--exec"],
      ["ls-remote", "--ex", "--exec"],
      ["ls-remote", "-c", "-c"],
      ["ls-remote", "--conf=k=v", "--config"],
      ["ls-remote", "--recurse-submodules", "--recurse-submodules"],
    ] as const)("%s refuses %s", async (operation, arg, entry) => {
      const err = await expectVaultError(() => run(operation, [arg]), ErrorCode.INVALID_GIT_CONFIG);
      expect(err.message === `disallowed git argument: ${entry}`).toBe(true);
    });

    it("a clone's --upload-pack=MARKER-7f3a is refused naming the vault's table entry, never the caller's argument", async () => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({ args: ["--upload-pack=MARKER-7f3a"] }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message.includes("MARKER-7f3a")).toBe(false);
      expect(err.message === "disallowed git argument: --upload-pack").toBe(true);
    });

    it("fetch refuses -o -u: a separated value is judged as a token of its own, so a dash-led one that spells a denied option is refused", async () => {
      const err = await expectVaultError(
        () => run("fetch", ["-o", "-u"]),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toBe("disallowed git argument: -u");
    });

    it.each([
      ["fetch", "--update-shallow"],
      ["fetch", "--unshallow"],
      ["fetch", "--prune"],
      ["fetch", "-p"],
      ["fetch", "--prune-tags"],
      ["fetch", "-P"],
      ["fetch", "--tags"],
      ["fetch", "-t"],
      ["fetch", "-n"],
      ["fetch", "--no-tags"],
      ["fetch", "--force"],
      ["fetch", "-f"],
      ["fetch", "--append"],
      ["fetch", "--atomic"],
      ["fetch", "--dry-run"],
      ["fetch", "--depth=1"],
      ["fetch", "--deepen=2"],
      ["fetch", "--shallow-since=2026-01-01"],
      ["fetch", "--refetch"],
      ["fetch", "--server-option=x"],
      ["fetch", "-ou"],
      ["fetch", "-ju"],
      ["fetch", "--jobs=2"],
      ["fetch", "--no-recurse-submodules"],
      ["fetch", "--no-write-fetch-head"],
      ["fetch", "--porcelain"],
      ["fetch", "--prefetch"],
      ["fetch", "--negotiation-tip=refs/heads/main"],
      ["fetch", "--auto-maintenance"],
      ["fetch", "--write-commit-graph"],
      ["fetch", "--show-forced-updates"],
      ["fetch", "-k"],
      ["fetch", "-4"],
      ["fetch", "-qv"],
      ["ls-remote", "--symref"],
      ["ls-remote", "--heads"],
      ["ls-remote", "--branches"],
      ["ls-remote", "-b"],
      ["ls-remote", "--tags"],
      ["ls-remote", "-t"],
      ["ls-remote", "--refs"],
      ["ls-remote", "-q"],
      ["ls-remote", "--exit-code"],
      ["ls-remote", "--exi"],
      ["ls-remote", "--get-url"],
      ["ls-remote", "--sort=-version:refname"],
      ["ls-remote", "--server-option=x"],
      ["ls-remote", "-ou"],
    ] as const)("control: %s admits %s (it reaches the allowlist)", async (operation, arg) => {
      await expect(run(operation, [arg])).rejects.toMatchObject({
        code: ErrorCode.COMMAND_NOT_ALLOWED,
      });
    });

    it.each(["origin", "main", "refs/heads/x", "-", "--", "--end-of-options"])(
      "a fetch takes no positional argument: %s",
      async (arg) => {
        const err = await expectVaultError(() => run("fetch", [arg]), ErrorCode.INVALID_GIT_CONFIG);
        expect(err.message).toBe(`a fetch takes no positional argument: ${arg}`);
      },
    );

    it.each(["origin", "https://8.8.4.4/other.git", "refs/heads/*", "--"])(
      "an ls-remote takes no positional argument: %s",
      async (arg) => {
        const err = await expectVaultError(
          () => run("ls-remote", [arg]),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(`an ls-remote takes no positional argument: ${arg}`);
      },
    );

    it.each(["clone", "pull", "push", "ls-remote"] as const)(
      "refspecs on a %s is refused",
      async (operation) => {
        const err = await expectVaultError(
          () =>
            injector.executeWithSecret(
              gitAction({ operation, refspecs: ["refs/heads/main"], working_directory: "./wd" }),
              SECRET,
              policy(),
              undefined,
            ),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe("refspecs is only accepted by a fetch");
      },
    );

    it("an empty refspecs list on a fetch is refused", async () => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({ operation: "fetch", refspecs: [], working_directory: "./wd" }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toBe("refspecs must not be empty");
    });

    it("a fetch refspec outside the grammar is refused before the allowlist, naming it", async () => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({
              operation: "fetch",
              refspecs: ["refs/heads/a:refs/heads/b"],
              working_directory: "./wd",
            }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toBe("unsupported fetch refspec: refs/heads/a:refs/heads/b");
    });

    it("negative refspecs alone are refused", async () => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({
              operation: "fetch",
              refspecs: ["^refs/heads/wip"],
              working_directory: "./wd",
            }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toBe("a fetch needs a refspec that is not negative: ^refs/heads/wip");
    });

    it("control: admitted refspecs reach the allowlist", async () => {
      await expect(
        injector.executeWithSecret(
          gitAction({
            operation: "fetch",
            refspecs: ["+refs/heads/*", "^refs/heads/wip/*", "refs/tags/v*"],
            working_directory: "./wd",
          }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    });
  });

  it("denies git by default when no command allowlist is set", async () => {
    await expect(
      injector.executeWithSecret(gitAction(), SECRET, policy(), undefined),
    ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
  });

  // The dangerous-argument matrix above only ever feeds `args`, but
  // `working_directory` reaches git's argv too — as the clone destination —
  // so without its own guard it is a second smuggling channel for exactly the
  // options that matrix rejects. Deny-by-default on the command allowlist is
  // the discriminator: rejection on the argument's *shape* happens first.
  describe("working_directory is not an argument-smuggling channel", () => {
    it.each([
      "-c",
      "--template=/tmp/evil",
      "--upload-pack=/tmp/evil",
      "--separate-git-dir=/tmp/evil",
      "--templ=/tmp/evil",
      "-",
    ])("rejects the dangerous-prefix working_directory %s", async (working_directory) => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(gitAction({ working_directory }), SECRET, policy(), undefined),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toContain("must not start with '-'");
    });

    it("rejects it on pull too, where it becomes the working directory", async () => {
      await expect(
        injector.executeWithSecret(
          gitAction({ operation: "pull", working_directory: "--exec=/tmp/evil" }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
    });

    it("control: an ordinary path passes the shape check and reaches the allowlist", async () => {
      await expect(
        injector.executeWithSecret(
          gitAction({ working_directory: "./checkout-dir" }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    });
  });

  // Without working_directory git reads a second
  // positional as the destination, so `clone <arg> -- <repository>` clones
  // `<arg>` — a host the allowlist never saw — into a directory named after
  // the validated URL. The refusal comes before the command allowlist.
  describe("a clone without working_directory takes no positional argument", () => {
    it.each([
      "https://8.8.8.8/org/other.git",
      "/tmp/local-repo",
      "1",
      "-",
      "--",
      "--end-of-options",
    ])("refuses %s", async (arg) => {
      const err = await expectVaultError(
        () => injector.executeWithSecret(gitAction({ args: [arg] }), SECRET, policy(), undefined),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toContain("takes no positional argument");
    });

    it("control: --option=value without working_directory, and a separate value with it, reach the allowlist", async () => {
      for (const action of [
        gitAction({ args: ["--depth=1", "-bmain"] }),
        gitAction({ args: ["--depth", "1"], working_directory: "./checkout-dir" }),
      ]) {
        await expect(
          injector.executeWithSecret(action, SECRET, policy(), undefined),
        ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
      }
    });
  });

  // A clone's transfer runs into the vault's relay in
  // full and the caller's clone is made from it, so a partial-clone filter
  // would leave a promisor origin whose lazy fetches run without the
  // credential. A clone refuses the filter family before any spawn.
  describe("a clone takes no partial-clone filter", () => {
    it.each([
      "--filter=blob:none",
      "--filter",
      "--filt=tree:0",
      "--also-filter-submodules",
      "--also-filter",
    ])("refuses %s", async (arg) => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({ args: [arg], working_directory: "./checkout-dir" }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toContain("disallowed git argument");
    });

    it("control: the negations, and --filter on a pull, reach the allowlist", async () => {
      for (const action of [
        gitAction({ args: ["--no-filter", "--no-also-filter-submodules"] }),
        gitAction({ operation: "pull", args: ["--filter=blob:none"], working_directory: "./wd" }),
      ]) {
        await expect(
          injector.executeWithSecret(action, SECRET, policy(), undefined),
        ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
      }
    });
  });

  // A pull's positional would be git's repository for the
  // credential-free local pull, with the vault's `-- <repository>` demoted to a
  // refspec — an scp-form URL is a valid refspec, so the local pull connects to
  // the positional's host. A pull takes option-shaped arguments only.
  describe("a pull takes no positional argument", () => {
    it.each(["git@evil.example:x/y.git", "origin", "main", "-", "--", "--end-of-options"])(
      "refuses %s",
      async (arg) => {
        const err = await expectVaultError(
          () =>
            injector.executeWithSecret(
              gitAction({ operation: "pull", args: [arg], working_directory: "./wd" }),
              SECRET,
              policy(),
              undefined,
            ),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toContain("a pull takes no positional argument");
      },
    );

    it("control: option-shaped pull arguments reach the allowlist", async () => {
      await expect(
        injector.executeWithSecret(
          gitAction({
            operation: "pull",
            args: ["--ff-only", "--depth=1", "-Xours", "--rebase=false"],
            working_directory: "./wd",
          }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    });
  });

  // A positional in a push's args would be git's
  // repository and the vault's trailing `-- <repository>` a refspec. git aborts
  // on that refspec before connecting today, but only by accident, so the push
  // takes option-shaped arguments only, as a clone without working_directory does.
  describe("a push takes no positional argument", () => {
    it.each([
      "https://8.8.8.8/org/other.git",
      "main",
      "HEAD:refs/heads/other",
      "-",
      "--",
      "--end-of-options",
    ])("refuses %s", async (arg) => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            gitAction({ operation: "push", args: [arg], working_directory: "./wd" }),
            SECRET,
            policy(),
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toContain("a push takes no positional argument");
    });

    it("control: option-shaped push arguments reach the allowlist", async () => {
      await expect(
        injector.executeWithSecret(
          gitAction({
            operation: "push",
            args: ["--force-with-lease", "--push-option=ci.skip", "-otrace"],
            working_directory: "./wd",
          }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    });
  });

  // The vault makes no repository without a work tree, a clone borrows
  // objects from no local repository, and a pull opens no editor.
  describe("a clone's and a pull's further denied arguments", () => {
    const REPOSITORY = "https://8.8.8.8/org/repo.git";
    let log: Mock;

    beforeEach(() => {
      log = vi.fn();
      readVersion.mockClear();
      spawnMock.mockClear();
    });

    async function expectDenied(
      operation: GitAction["operation"],
      args: string[],
      entry: string,
      repository: string = REPOSITORY,
      destination?: string,
    ): Promise<void> {
      const err = await expectVaultError(
        () =>
          new GitInjector({ log } as unknown as AuditLogger).executeWithSecret(
            {
              type: "git",
              operation,
              repository,
              args,
              ...(destination !== undefined
                ? { working_directory: destination }
                : operation === "clone" || operation === "ls-remote"
                  ? {}
                  : { working_directory: "./wd" }),
            },
            SECRET,
            policy({
              command_allowlist: GIT === null ? [] : [GIT],
              url_allowlist: ["https://8.8.8.8/*"],
            }),
            undefined,
            "secret-1",
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toBe(`disallowed git argument: ${entry}`);
      expect(log.mock.calls).toEqual([
        [
          {
            eventType: "secret.use",
            secretId: "secret-1",
            detail: { context: "git", operation, error: "INVALID_GIT_CONFIG" },
            success: false,
          },
        ],
      ]);
      expect(readVersion).toHaveBeenCalledTimes(0);
      expect(spawnMock).toHaveBeenCalledTimes(0);
    }

    async function expectAdmitted(operation: GitAction["operation"], args: string[]) {
      await expect(
        injector.executeWithSecret(
          gitAction({
            operation,
            args,
            ...(operation === "clone" || operation === "ls-remote"
              ? {}
              : { working_directory: "./wd" }),
          }),
          SECRET,
          policy(),
          undefined,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    }

    it.each([
      ["--bare", "--bare"],
      ["--bar", "--bare"],
      ["--naked", "--naked"],
      ["--nak", "--naked"],
      ["--mirror", "--mirror"],
      ["--mir", "--mirror"],
      ["--reference=/x", "--reference"],
      ["--reference", "--reference"],
      ["--ref", "--reference"],
      ["--reference-if-able=/x", "--reference-if-able"],
      ["--shared", "--shared"],
      ["--sha", "--shared"],
      ["-s", "-s"],
      ["-ns", "-s"],
      ["-qs", "-s"],
    ] as const)(
      "a clone makes no repository without a work tree and borrows from none: %s is refused naming %s",
      async (arg, entry) => {
        await expectDenied("clone", [arg], entry);
      },
    );

    it("a --bare clone of https://8.8.8.8/org/\\u200c.git, whose directory git would name \\u200c.git, is refused by the argument table", async () => {
      await expectDenied("clone", ["--bare"], "--bare", "https://8.8.8.8/org/\u200c.git");
    });

    it.each([
      "--branch=s",
      "-bs",
      "-os",
      "--no-tags",
      "--no-checkout",
      "--shallow-since=2020-01-01",
      "--shallow-exclude=x",
      "--single-branch",
      "--sparse",
      "--server-option=x",
      "--reject-shallow",
      "--remote-submodules",
      "--ref-format=reftable",
      "--dissociate",
      "--local",
      "-l",
      "--no-hardlinks",
      "--revision=x",
    ])("a clone keeps its other options: %s reaches the allowlist", async (arg) => {
      await expectAdmitted("clone", [arg]);
    });

    it.each([
      ["--edit", "--edit"],
      ["--ed", "--edit"],
      ["--edit=x", "--edit"],
      ["-e", "-e"],
      ["-qe", "-e"],
    ] as const)("a pull takes no editor: %s is refused naming %s", async (arg, entry) => {
      await expectDenied("pull", [arg], entry);
    });

    it.each([
      "--rebase=interactive",
      "--rebase=i",
      "--reb=i",
      "--reba=interactive",
      "-ri",
      "-rinteractive",
      "-qri",
      " --rebase=i ",
    ])("a pull takes no interactive rebase, in any spelling: %j", async (arg) => {
      await expectDenied("pull", [arg], "--rebase=interactive");
    });

    it.each(
      [
        ["--rebase"],
        ["-r"],
        ["--rebase=true"],
        ["--rebase=false"],
        ["--rebase=merges"],
        ["--no-rebase"],
        ["--no-edit"],
        ["-Xours"],
        ["-sours"],
        ["-r", "--ff-only"],
      ].map((args) => [args.join(" "), args] as const),
    )(
      "a pull keeps every other rebase and --no-edit: %s reaches the allowlist",
      async (_label, args) => {
        await expectAdmitted("pull", [...args]);
      },
    );

    it.each(["-rmerges", "-rtrue", "-Xtheirs", "-srecursive", "-stheirs", "-Skeyid"])(
      "a pull keeps a short option whose attached value holds an e: %s reaches the allowlist",
      async (arg) => {
        await expectAdmitted("pull", [arg]);
      },
    );

    it.each(
      (["pull", "fetch", "clone", "push", "ls-remote"] as const).flatMap((operation) =>
        ["--no-upload-pack", "--no-upload", "--no-upload-p", "--no-upload-pack=x"].map(
          (arg) => [operation, arg] as const,
        ),
      ),
    )(
      "no operation takes the negation of --upload-pack, which would cancel the vault's own: %s %s is refused naming --no-upload-pack",
      async (operation, arg) => {
        await expectDenied(operation, [arg], "--no-upload-pack");
      },
    );

    it.each([
      ["pull", "--no-edit"],
      ["pull", "--no-tags"],
      ["pull", "--no-rebase"],
      ["pull", "--no-ff"],
      ["fetch", "--no-tags"],
      ["fetch", "--no-recurse-submodules"],
      ["clone", "--no-tags"],
      ["push", "--no-verify"],
    ] as const)(
      "the negations beside --no-upload-pack are kept: %s %s reaches the allowlist",
      async (operation, arg) => {
        await expectAdmitted(operation, [arg]);
      },
    );

    it.each([
      ["push", "--mirror"],
      ["fetch", "--edit"],
      ["fetch", "--mirror"],
      ["ls-remote", "--mirror"],
    ] as const)(
      "a push keeps --mirror; a fetch and an ls-remote are not asked for a clone's entries: %s %s reaches the allowlist",
      async (operation, arg) => {
        await expectAdmitted(operation, [arg]);
      },
    );

    // From git 2.98 a clone's --ref-storage-format, its hidden alias --ref-format
    // and --object-storage-format take `<format>://<path>`, and git writes the
    // clone's refs or objects at that path. git reads a long option under every
    // unambiguous abbreviation (measured on git 2.98.0: `--ref-` and `--ob` are
    // the shortest), its value behind `=` or in the next token.
    describe("a clone names no storage of its own", () => {
      const spellings = (name: string, shortest: string): string[] =>
        Array.from({ length: name.length - shortest.length + 1 }, (_, i) =>
          name.slice(0, shortest.length + i),
        );
      const labelled = (rows: string[][]) => rows.map((args) => [args.join(" "), args] as const);
      const OBJECT_SPELLINGS = spellings("--object-storage-format", "--o");
      const REF_SPELLINGS = [
        ...spellings("--ref-storage-format", "--ref-"),
        ...spellings("--ref-format", "--ref-f"),
      ];
      const refEntry = (name: string) =>
        "--ref-storage-format".startsWith(name) ? "--ref-storage-format" : "--ref-format";

      it.each(
        labelled(
          OBJECT_SPELLINGS.flatMap((name) => [
            [`${name}=files:///elsewhere`],
            [`${name}=files`],
            [name],
            [name, "files:///elsewhere"],
          ]),
        ),
      )(
        "a clone takes no --object-storage-format, under any abbreviation, with a value, without one or with one in a token of its own: %s is refused",
        async (_label, args) => {
          await expectDenied(
            "clone",
            [...args],
            "--object-storage-format",
            REPOSITORY,
            "./checkout-dir",
          );
        },
      );

      it.each(
        REF_SPELLINGS.flatMap((name) =>
          labelled([
            [`${name}=files:///elsewhere`],
            [`${name}=reftable:///elsewhere`],
            [name],
            [name, "reftable"],
            [name, "files:///elsewhere"],
          ]).map(([label, args]) => [label, args, refEntry(name)] as const),
        ),
      )(
        "a clone takes --ref-storage-format and --ref-format, under any abbreviation, with no path, no other value and no value in a token of its own: %s is refused naming %s",
        async (_label, args, entry) => {
          await expectDenied("clone", [...args], entry, REPOSITORY, "./checkout-dir");
        },
      );

      it.each(
        ["--ref-storage-format", "--ref-format"].flatMap((name) =>
          [
            "",
            "files://",
            "files://relative",
            "reftable://relative",
            "Files",
            "REFTABLE",
            "files ",
            "files\n",
            "files,reftable",
            "sqlite",
          ].map((value) => [name, value] as const),
        ),
      )("%s takes no value but files or reftable: %j is refused", async (name, value) => {
        await expectDenied("clone", [`${name}=${value}`], name);
      });

      it.each([
        [" --ref-format=reftable", "--ref-format"],
        ["--ref-format=reftable ", "--ref-format"],
        ["\t--ref-storage-format=files", "--ref-storage-format"],
        ["--ref-formats=files", "--ref-format"],
        ["--ref-storage-format-x=reftable", "--ref-storage-format"],
      ] as const)(
        "an admitted value passes only in the option's own word, as sent: %j is refused naming %s",
        async (arg, entry) => {
          await expectDenied("clone", [arg], entry);
        },
      );

      it.each([
        ["--ref=files:///elsewhere", "--reference"],
        ["--ref=reftable", "--reference"],
        ["--re=files:///elsewhere", "--receive-pack"],
        ["--r=reftable", "--receive-pack"],
      ] as const)(
        "the abbreviations git 2.98 calls ambiguous stay refused by the entries that held them: %s names %s",
        async (arg, entry) => {
          await expectDenied("clone", [arg], entry);
        },
      );

      it.each(REF_SPELLINGS.flatMap((name) => [`${name}=files`, `${name}=reftable`]))(
        "control: the two formats the gate serves pass, under any abbreviation: %s reaches the allowlist",
        async (arg) => {
          await expectAdmitted("clone", [arg]);
        },
      );

      it.each(["files", "reftable", "", "files://", "files:///elsewhere", "reftable://x", "Files"])(
        "a clone's ref storage %j passes the argument table exactly where the gate serves it in a repository",
        async (value) => {
          await expectVaultError(
            () =>
              injector.executeWithSecret(
                gitAction({ args: [`--ref-storage-format=${value}`] }),
                SECRET,
                policy(),
                undefined,
              ),
            servesRefStorage(`${value}\0`)
              ? ErrorCode.COMMAND_NOT_ALLOWED
              : ErrorCode.INVALID_GIT_CONFIG,
          );
        },
      );

      it.each([
        "--no-ref-storage-format",
        "--no-ref-format",
        "--no-ref-s",
        "--no-object-storage-format",
        "--no-ob",
        "--origin=upstream",
        "--or=upstream",
        "--orig=upstream",
      ])(
        "control: the negations, which take no value, and --origin beside --object-storage-format are kept: %s reaches the allowlist",
        async (arg) => {
          await expectAdmitted("clone", [arg]);
        },
      );
    });
  });
});

describeGit("GitInjector target enforcement (git resolvable)", () => {
  const injector = new GitInjector(null);
  const allowGit = (overrides: Partial<InjectionPolicy> = {}) =>
    policy({ command_allowlist: [GIT as string], ...overrides });

  it("rejects a plaintext http remote (HTTPS required)", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({ repository: "http://8.8.8.8/repo.git" }),
        SECRET,
        allowGit(),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_HTTPS_REQUIRED });
  });

  it("rejects an HTTPS remote outside the URL allowlist", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({ repository: "https://8.8.8.8/evil.git" }),
        SECRET,
        allowGit({ url_allowlist: ["https://github.com/*"] }),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
  });

  it("rejects an SSH remote host outside the host allowlist", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({ operation: "push", repository: "git@evil.example.com:org/repo.git" }),
        SECRET,
        allowGit({ host_allowlist: ["github.com"] }),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
  });

  it.each([
    ["git@github.com:org/repo.git", "github.com"],
    ["user.name@host.example:path", "host.example"],
  ])("still reads %s as SSH and judges the host %s (controls)", async (repository) => {
    const err = await expectVaultError(
      () =>
        injector.executeWithSecret(
          gitAction({ repository }),
          SECRET,
          allowGit({ host_allowlist: ["allowed.invalid"] }),
          undefined,
        ),
      ErrorCode.HOST_NOT_ALLOWED,
    );
    expect(err.message).toBe(`Host not in secret allowlist: ${repository}`);
  });

  it("requires pinned host keys for an allowlisted SSH remote", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({ operation: "push", repository: "git@github.com:org/repo.git" }),
        SECRET,
        allowGit({ host_allowlist: ["github.com"] }),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.SSH_NOT_CONFIGURED });
  });

  it("requires working_directory for pull/push", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({ operation: "pull", repository: "https://8.8.8.8/repo.git" }),
        SECRET,
        allowGit({ url_allowlist: ["https://8.8.8.8/*"] }),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_GIT_CONFIG });
  });

  it("refuses an HTTPS remote when the url_allowlist is empty (deny-by-default)", async () => {
    await expect(
      injector.executeWithSecret(
        gitAction({
          operation: "clone",
          repository: "https://8.8.8.8/repo.git",
        }),
        SECRET,
        allowGit(),
        undefined,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
  });

  it("refuses an SSH remote when the host_allowlist is empty (deny-by-default)", async () => {
    const config: ConnectionConfig = {
      ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAABOGUS"] },
    };
    await expect(
      injector.executeWithSecret(
        gitAction({ operation: "clone", repository: "git@github.com:org/repo.git" }),
        SECRET,
        allowGit(),
        config,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
  });

  it.skipIf(SSH === null)(
    "accepts an allowlisted SSH remote config shape (reaches agent start)",
    async () => {
      // github.com allowlisted + a (bogus) pinned key: the injector proceeds past
      // target validation. We only assert it does NOT reject on policy grounds.
      const config: ConnectionConfig = {
        ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAABOGUS"] },
      };
      const badKey = new Uint8Array(Buffer.from("not-a-valid-key"));
      await expect(
        injector.executeWithSecret(
          gitAction({ operation: "clone", repository: "git@github.com:org/repo.git" }),
          badKey,
          allowGit({ host_allowlist: ["github.com"] }),
          config,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.SSH_AGENT_FAILED });
    },
  );
});

describe("GitInjector reads the value's text through a view: no Buffer.from took the value", () => {
  const injector = new GitInjector(null);
  let from: MockInstance<typeof Buffer.from>;

  beforeEach(() => {
    from = vi.spyOn(Buffer, "from");
  });

  afterEach(() => {
    from.mockRestore();
  });

  it("an HTTPS use refused at a denied argument", async () => {
    const value = Uint8Array.from(SECRET);

    await expectVaultError(
      () => injector.executeWithSecret(gitAction({ args: ["-c"] }), value, policy(), undefined),
      ErrorCode.INVALID_GIT_CONFIG,
    );

    expect(copiesOf(from, value)).toHaveLength(0);
  });

  // Skipped where no supported git or no native ssh client resolves.
  it.skipIf(GIT === null || SSH === null)("an SSH use that reaches the key's load", async () => {
    const value = new TextEncoder().encode("not-a-valid-key");

    await expectVaultError(
      () =>
        injector.executeWithSecret(
          gitAction({ operation: "clone", repository: "git@github.com:org/repo.git" }),
          value,
          policy({ command_allowlist: [GIT as string], host_allowlist: ["github.com"] }),
          { ssh: { known_hosts: ["github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAABOGUS"] } },
        ),
      ErrorCode.SSH_AGENT_FAILED,
    );

    expect(copiesOf(from, value)).toHaveLength(0);
  });
});
