import { execFileSync, spawnSync } from "node:child_process";
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { GitAction, InjectionPolicy } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { startGitSmartHttp } from "./__fixtures__/git-smart-http.js";
import type { Listener } from "./__fixtures__/git-smart-http.js";
import {
  copyOf,
  GIT_DEADLINE_MS,
  url as listenerUrl,
  quiet,
  oid as revParse,
  withProcessEnv,
} from "./__fixtures__/git-suite.js";
import { tierRequired } from "./__fixtures__/platform-tier.js";
import { resolveSupportedGit } from "./__fixtures__/supported-git.js";
import { overrideTempEnv, restoreTempEnv } from "./__fixtures__/temp-env.js";
import { GitInjector } from "./git-injector.js";
import {
  expectAbsent,
  expectVaultError,
  gitEnv as gitTestEnv,
  listTree,
  treeChanges,
} from "@harpoc/test-utils";
import type { TreeListing } from "@harpoc/test-utils";

/**
 * M6: a fetch runs its one credential-bearing step into a vault-written
 * relay and lands the result in the caller's tree by a credential-free local
 * `fetch` — branches under `refs/remotes/<remote>/`, tags under `refs/tags/` —
 * on real git against a smart-HTTP listener on 127.0.0.1 that answers every
 * request 401 without the Basic credential.
 */

const GIT = resolveSupportedGit();
// Skipped where no supported git resolves.
const describeGit = describe.skipIf(GIT === null);

const USER = "vaultuser";
const TOKEN = "S3CRET-TOKEN-xyz";
const SECRET = new Uint8Array(Buffer.from(`${USER}:${TOKEN}`));

it("ssh-live tier: required legs fail instead of skipping when git is unresolvable", () => {
  if (GIT === null && tierRequired("ssh-live")) {
    throw new Error(
      'HARPOC_REQUIRE_PLATFORM_TESTS demands the "ssh-live" tier but no supported git resolves',
    );
  }
});

describeGit("Git fetch through the relay — real git over smart HTTP (M6)", () => {
  const injector = new GitInjector(null);
  let root: string;
  let srv: string;
  let template: { seed: string; still: string; wd: string };
  let shared: { dir: string; built: TreeListing }[] = [];
  let run: string;
  let vaultTemp: string;
  let wd: string;
  let remote: string;
  let server: Listener;
  let gitEnv: NodeJS.ProcessEnv;
  let saved: { TMPDIR?: string; TMP?: string; TEMP?: string } | undefined;

  const gitIn =
    (env: NodeJS.ProcessEnv) =>
    (cwd: string, ...args: string[]): string =>
      execFileSync(GIT as string, args, {
        cwd,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 20_000,
      });
  const git = (cwd: string, ...args: string[]): string => gitIn(gitEnv)(cwd, ...args);

  const url = (name: string) => listenerUrl(server.port, name);

  function policy(): InjectionPolicy {
    return {
      url_allowlist: [`http://127.0.0.1:${String(server.port)}/*`],
      command_allowlist: [GIT as string],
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
    };
  }

  function fetchThroughInjector(
    rest: Omit<GitAction, "type" | "operation" | "repository" | "working_directory">,
  ) {
    return injector.executeWithSecret(
      {
        type: "git",
        operation: "fetch",
        repository: url(remote),
        working_directory: wd,
        ...rest,
      },
      SECRET,
      policy(),
      undefined,
    );
  }

  const refsIn = (dir: string, ...patterns: string[]) =>
    git(dir, "for-each-ref", "--format=%(refname) %(objectname)", ...patterns)
      .split("\n")
      .filter(Boolean);
  const refsOf = (...patterns: string[]) => refsIn(wd, ...patterns);
  const oid = (dir: string, rev: string) => revParse(git, dir, rev);

  /** The remote moves: main gains a commit tagged v3, `new` appears, `other` is deleted, `side` is rewritten. */
  function moveRemote(templateGit: ReturnType<typeof gitIn>, seed: string, bare: string): void {
    templateGit(seed, "checkout", "-q", "side");
    templateGit(seed, "reset", "-q", "--hard", "main~2");
    writeFileSync(join(seed, "s.txt"), "rewritten\n");
    templateGit(seed, "add", "s.txt");
    templateGit(seed, "commit", "-q", "-m", "side2");
    templateGit(seed, "push", "-q", "-f", bare, "side");
    templateGit(seed, "checkout", "-q", "main");
    writeFileSync(join(seed, "f.txt"), "4\n");
    templateGit(seed, "commit", "-q", "-am", "c4");
    templateGit(seed, "tag", "v3");
    templateGit(seed, "push", "-q", bare, "main", "v3");
    templateGit(seed, "push", "-q", bare, "main~1:refs/heads/new");
    templateGit(bare, "branch", "-D", "other");
  }

  /**
   * Throws where a branch of `moveRemote` stands on the remote as the tree knows it: the row that
   * reads that branch would be served nothing, and an absence it asserts would prove nothing.
   */
  function assertMoved(served: string[], known: string[]): void {
    const tip = (refs: string[], name: string) =>
      refs.find((ref) => ref.startsWith(`${name} `))?.slice(name.length + 1);
    const still = ["main", "side", "new", "other"].filter(
      (branch) =>
        tip(served, `refs/heads/${branch}`) === tip(known, `refs/remotes/origin/${branch}`),
    );
    if (still.length > 0)
      throw new Error(`the template's remote has not moved on: ${still.join(", ")}`);
  }

  /** Puts the row's tree on a copy of the bare repository `from`, which the row may write to. */
  function ownRemote(from: string): string {
    remote = `${basename(run)}.git`;
    const bare = copyOf(from, join(srv, remote));
    git(wd, "remote", "set-url", "origin", url(remote));
    return bare;
  }

  async function expectRemoteNamedByByteNotFound(): Promise<void> {
    git(wd, "remote", "set-url", "origin", `${url("repo.git")}/`);
    appendFileSync(
      join(wd, ".git", "config"),
      Buffer.concat([
        Buffer.from('[remote "o'),
        Buffer.from([0xff]),
        Buffer.from(`"]\n\turl = ${url("repo.git")}\n`),
      ]),
    );
    const before = refsOf();
    const err = await withProcessEnv({ LC_ALL: "C.UTF-8" }, () =>
      expectVaultError(
        () =>
          injector.executeWithSecret(
            {
              type: "git",
              operation: "fetch",
              repository: url("repo.git"),
              working_directory: wd,
            },
            SECRET,
            { ...policy(), env_allowlist: ["LC_ALL"] },
            undefined,
          ),
        ErrorCode.INVALID_GIT_CONFIG,
      ),
    );
    expect(err.code).toBe(ErrorCode.INVALID_GIT_CONFIG);
    expect(err.message).toBe(`no remote of the working tree has the URL ${url("repo.git")}`);
    expect(refsOf()).toEqual(before);
  }

  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), "harpoc-git-fetch-"));
    const emptyConfig = join(root, "empty.gitconfig");
    writeFileSync(emptyConfig, "");
    gitEnv = gitTestEnv(emptyConfig);
    srv = join(root, "srv");
    mkdirSync(srv);
  });

  beforeAll(async () => {
    server = await startGitSmartHttp({
      git: GIT as string,
      projectRoot: srv,
      user: USER,
      token: TOKEN,
      env: gitEnv,
    });
    // Where git detaches its maintenance (seen on Linux), a commit and a push leave it running behind
    // them, and a copy taken then can meet its lock file and fail `ENOENT`; a push hands its
    // receiving side no `-c`, only this file.
    const noMaintenance = join(root, "template.gitconfig");
    writeFileSync(noMaintenance, "[maintenance]\n\tauto = false\n");
    const templateGit = gitIn(gitTestEnv(noMaintenance));
    const dir = join(root, "template");
    mkdirSync(dir);
    const seed = join(dir, "seed");
    templateGit(dir, "init", "-q", "-b", "main", seed);
    for (const n of ["1", "2", "3"]) {
      writeFileSync(join(seed, "f.txt"), `${n}\n`);
      templateGit(seed, "add", "f.txt");
      templateGit(seed, "commit", "-q", "-m", `c${n}`);
    }
    templateGit(seed, "tag", "v1", "HEAD~2");
    templateGit(seed, "branch", "other", "HEAD~1");
    templateGit(seed, "checkout", "-q", "-b", "side", "HEAD~2");
    writeFileSync(join(seed, "s.txt"), "side\n");
    templateGit(seed, "add", "s.txt");
    templateGit(seed, "commit", "-q", "-m", "side");
    templateGit(seed, "checkout", "-q", "main");
    const still = join(dir, "still.git");
    templateGit(dir, "clone", "-q", "--bare", seed, still);
    const tree = join(dir, "wd");
    templateGit(dir, "clone", "-q", still, tree);
    templateGit(tree, "remote", "set-url", "origin", url("repo.git"));
    templateGit(tree, "branch", "localonly", "main~1");
    templateGit(tree, "tag", "localtag", "main~1");
    const moved = copyOf(still, join(srv, "repo.git"));
    moveRemote(templateGit, copyOf(seed, join(dir, "moved-seed")), moved);
    assertMoved(refsIn(moved), refsIn(tree, "refs/remotes/origin/"));
    template = { seed, still, wd: tree };
    shared = [dir, moved].map((at) => ({ dir: at, built: listTree(at) }));
  }, 120_000);

  beforeEach(() => {
    run = mkdtempSync(join(root, "run-"));
    remote = "repo.git";
    wd = copyOf(template.wd, join(run, "wd"));
    vaultTemp = mkdtempSync(join(root, "vault-tmp-"));
    saved = overrideTempEnv(vaultTemp);
  });

  afterEach(() => {
    if (saved !== undefined) {
      restoreTempEnv(saved);
      saved = undefined;
    }
    expect(readdirSync(vaultTemp)).toEqual([]);
  });

  afterAll(async () => {
    try {
      if (server !== undefined) await server.close();
      expect(
        shared.flatMap(({ dir, built }) => treeChanges(dir, built)),
        "a row wrote to the template or the served remote: it takes a copy of its own, a remote's by ownRemote",
      ).toEqual([]);
    } finally {
      if (root !== undefined)
        rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("a new branch lands under refs/remotes/origin/, a moved branch moves, a rewritten branch is taken under the +, and the local branches, the checked-out branch and the config stay", async () => {
    const config = readFileSync(join(wd, ".git", "config"));
    const localMain = oid(wd, "main");
    const localOnly = oid(wd, "localonly");
    const result = await fetchThroughInjector({});
    expectAbsent(JSON.stringify(result), TOKEN, "the result");
    expect(result.exit_code, result.stderr).toBe(0);
    expect(result.operation).toBe("fetch");
    const bare = join(srv, "repo.git");
    expect(oid(wd, "refs/remotes/origin/main")).toBe(oid(bare, "main"));
    expect(oid(wd, "refs/remotes/origin/new")).toBe(oid(bare, "new"));
    expect(oid(wd, "refs/remotes/origin/side")).toBe(oid(bare, "side"));
    expect(oid(wd, "refs/tags/v3")).toBe(oid(bare, "v3"));
    expect(refsOf("refs/remotes/origin/other")).toHaveLength(1);
    expect(git(wd, "symbolic-ref", "HEAD").trim()).toBe("refs/heads/main");
    expect(oid(wd, "main")).toBe(localMain);
    expect(oid(wd, "localonly")).toBe(localOnly);
    expect(refsOf("refs/remotes/origin/localonly")).toEqual([]);
    expect(git(wd, "status", "--porcelain")).toBe("");
    expect(readFileSync(join(wd, ".git", "config")).equals(config)).toBe(true);
    expectAbsent(readFileSync(join(wd, ".git", "FETCH_HEAD"), "utf8"), TOKEN, "FETCH_HEAD");
  });

  it("--prune removes a branch deleted on the remote; a refspec naming one branch prunes nothing else", async () => {
    const one = await fetchThroughInjector({ args: ["--prune"], refspecs: ["refs/heads/main"] });
    expect(one.exit_code, one.stderr).toBe(0);
    expect(refsOf("refs/remotes/origin/other")).toHaveLength(1);
    expect(refsOf("refs/remotes/origin/side")).toHaveLength(1);
    expect(refsOf("refs/remotes/origin/new")).toEqual([]);
    const all = await fetchThroughInjector({ args: ["--prune"] });
    expect(all.exit_code, all.stderr).toBe(0);
    expect(refsOf("refs/remotes/origin/other")).toEqual([]);
    expect(refsOf("refs/remotes/origin/new")).toHaveLength(1);
  });

  it("tags: followed into the fetched history by default, none under --no-tags, every one under --tags", async () => {
    const bare = ownRemote(join(srv, "repo.git"));
    git(bare, "tag", "far", "side");
    const followed = await fetchThroughInjector({ refspecs: ["refs/heads/main"] });
    expect(followed.exit_code, followed.stderr).toBe(0);
    expect(refsOf("refs/tags/v3")).toHaveLength(1);
    expect(refsOf("refs/tags/far")).toEqual([]);
    git(bare, "tag", "nearer", "main");
    const none = await fetchThroughInjector({ args: ["--no-tags"], refspecs: ["refs/heads/main"] });
    expect(none.exit_code, none.stderr).toBe(0);
    expect(refsOf("refs/tags/nearer", "refs/tags/far")).toEqual([]);
    const all = await fetchThroughInjector({ args: ["--tags"], refspecs: ["refs/heads/main"] });
    expect(all.exit_code, all.stderr).toBe(0);
    expect(refsOf("refs/tags/far")).toHaveLength(1);
    expect(refsOf("refs/tags/localtag")).toHaveLength(1);
  });

  it("refspecs: a branch lands under refs/remotes/origin/, a tag pattern under refs/tags/, a negative refspec excludes", async () => {
    const result = await fetchThroughInjector({
      args: ["--no-tags"],
      refspecs: ["+refs/heads/*", "^refs/heads/new", "refs/tags/v3"],
    });
    expect(result.exit_code, result.stderr).toBe(0);
    expect(refsOf("refs/remotes/origin/new")).toEqual([]);
    expect(oid(wd, "refs/remotes/origin/main")).toBe(oid(join(srv, "repo.git"), "main"));
    expect(oid(wd, "refs/tags/v3")).toBe(oid(join(srv, "repo.git"), "v3"));
  });

  it("without the +, a rewritten branch is refused by the local step as git's own fetch refuses it", async () => {
    const before = oid(wd, "refs/remotes/origin/side");
    const result = await fetchThroughInjector({ refspecs: ["refs/heads/side"] });
    expect(result.exit_code, result.stderr).toBe(1);
    expect(result.stderr).toContain("[rejected]");
    expect(oid(wd, "refs/remotes/origin/side")).toBe(before);
    const own = spawnSync(
      GIT as string,
      ["fetch", join(srv, "repo.git"), "refs/heads/side:refs/remotes/origin/side"],
      // git translates `[rejected]`, and the vault hands its step no locale.
      {
        cwd: wd,
        env: { ...gitEnv, LC_ALL: "C" },
        encoding: "utf8",
        timeout: GIT_DEADLINE_MS,
        killSignal: "SIGKILL",
      },
    );
    if (own.error !== undefined) throw own.error;
    expect(own.status, own.stderr).toBe(1);
    expect(own.stderr).toContain("[rejected]");
    expect(oid(wd, "refs/remotes/origin/side")).toBe(before);
  });

  it("--depth=1 leaves a full tree shallow; --unshallow completes it", async () => {
    const shallow = await fetchThroughInjector({ args: ["--depth=1"] });
    expect(shallow.exit_code, shallow.stderr).toBe(0);
    expect(git(wd, "rev-parse", "--is-shallow-repository").trim()).toBe("true");
    const full = await fetchThroughInjector({ args: ["--unshallow"] });
    expect(full.exit_code, full.stderr).toBe(0);
    expect(git(wd, "rev-parse", "--is-shallow-repository").trim()).toBe("false");
    expect(git(wd, "rev-list", "--count", "refs/remotes/origin/main").trim()).toBe("4");
  });

  it("the tree's remote for the repository names the destination (`up.stream/x`)", async () => {
    git(wd, "remote", "rename", "origin", "up.stream/x");
    const result = await fetchThroughInjector({ refspecs: ["refs/heads/new"] });
    expect(result.exit_code, result.stderr).toBe(0);
    expect(oid(wd, "refs/remotes/up.stream/x/new")).toBe(oid(join(srv, "repo.git"), "new"));
  });

  it("a `remote.<repository>.fetch` of the tree's config moves and creates no local branch: the local fetch takes the vault's refspecs alone", async () => {
    git(wd, "config", `remote.${url("repo.git")}.fetch`, "+refs/heads/*:refs/heads/*");
    git(wd, "checkout", "-q", "-b", "work");
    const localMain = oid(wd, "main");
    const branches = refsOf("refs/heads/");
    const result = await fetchThroughInjector({});
    expect(result.exit_code, result.stderr).toBe(0);
    expect(oid(wd, "main")).toBe(localMain);
    expect(refsOf("refs/heads/")).toEqual(branches);
    expect(git(wd, "symbolic-ref", "HEAD").trim()).toBe("refs/heads/work");
    const bare = join(srv, "repo.git");
    expect(oid(wd, "refs/remotes/origin/main")).toBe(oid(bare, "main"));
    expect(oid(wd, "refs/remotes/origin/new")).toBe(oid(bare, "new"));
  });

  it("a tree with no remote on the repository's URL, or two, is refused and left as it was", async () => {
    git(wd, "remote", "set-url", "origin", `${url("repo.git")}/`);
    const before = refsOf();
    const none = await expectVaultError(
      () => fetchThroughInjector({}),
      ErrorCode.INVALID_GIT_CONFIG,
    );
    expect(none.message).toBe(`no remote of the working tree has the URL ${url("repo.git")}`);
    git(wd, "remote", "add", "a", url("repo.git"));
    git(wd, "remote", "add", "b", url("repo.git"));
    const two = await expectVaultError(
      () => fetchThroughInjector({}),
      ErrorCode.INVALID_GIT_CONFIG,
    );
    expect(two.message).toBe(`2 remotes of the working tree have the URL ${url("repo.git")}`);
    expect(refsOf()).toEqual(before);
  });

  it.runIf(process.platform === "linux")(
    "a remote on the repository's URL whose name holds the byte 0xFF is not found by the lookup in the caller's UTF-8 locale: LC_ALL allowlisted and C.UTF-8 in the process, the fetch refused and the tree as it was (Linux only: glibc's regex leaves that key out under a UTF-8 locale; macOS's gits leave it out there too, the next row; Git for Windows lists it under every locale)",
    expectRemoteNamedByByteNotFound,
  );

  // Skipped off macOS: the refusal rests on its own gits, Homebrew's and Apple's, leaving the key out.
  it.runIf(process.platform === "darwin")(
    "a remote on the repository's URL whose name holds the byte 0xFF, on macOS: the fetch refused and the tree as it was",
    expectRemoteNamedByByteNotFound,
  );

  it("no hook of the caller's tree runs during the fetch, while git's own fetch runs its reference-transaction hook", async () => {
    const marker = join(root, `hook-${String(Date.now())}`);
    const hook = join(wd, ".git", "hooks", "reference-transaction");
    writeFileSync(hook, `#!/bin/sh\necho ran >> "${marker.replace(/\\/g, "/")}"\ncat >/dev/null\n`);
    chmodSync(hook, 0o755);
    const result = await fetchThroughInjector({ args: ["--auto-maintenance"] });
    expect(result.exit_code, result.stderr).toBe(0);
    expect(existsSync(marker)).toBe(false);
    git(wd, "fetch", "-q", join(srv, "repo.git"), "+refs/heads/main:refs/remotes/control/main");
    expect(existsSync(marker)).toBe(true);
  });

  it("a repository URL carrying the credential's username is still found as the tree's remote", async () => {
    quiet(() =>
      rmSync(join(srv, USER), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
    );
    quiet(() => copyOf(join(srv, "repo.git"), join(srv, USER, "repo.git")));
    const userUrl = url(`${USER}/repo.git`);
    quiet(() => git(wd, "remote", "set-url", "origin", userUrl));
    const outcome = await injector
      .executeWithSecret(
        { type: "git", operation: "fetch", repository: userUrl, working_directory: wd },
        SECRET,
        policy(),
        undefined,
      )
      .then(
        (r) => r.exit_code,
        (e: unknown) => (e instanceof VaultError ? e.code : "threw"),
      );
    expect(outcome).toBe(0);
    const remoteNew = quiet(() => oid(join(srv, USER, "repo.git"), "new"));
    expect(oid(wd, "refs/remotes/origin/new")).toBe(remoteNew);
  });

  it("a remote whose name carries the credential's username is found like any other", async () => {
    quiet(() => git(wd, "remote", "rename", "origin", `${USER}-fork`));
    const result = await fetchThroughInjector({});
    expect(result.exit_code).toBe(0);
    const landed = quiet(() => oid(wd, `refs/remotes/${USER}-fork/new`));
    expect(landed).toBe(oid(join(srv, "repo.git"), "new"));
    expectAbsent(JSON.stringify(result), USER);
    expectAbsent(JSON.stringify(result), TOKEN);
  });

  it("a submodule whose pointer the fetched commits move is left to the caller: the local fetch does not recurse", async () => {
    const bare = ownRemote(template.still);
    const seed = copyOf(template.seed, join(run, "seed"));
    const subSeed = join(root, `sub-seed-${String(Date.now())}`);
    git(root, "init", "-q", "-b", "main", subSeed);
    writeFileSync(join(subSeed, "a.txt"), "1\n");
    git(subSeed, "add", "a.txt");
    git(subSeed, "commit", "-q", "-m", "s1");
    rmSync(join(srv, "sub.git"), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    git(srv, "clone", "-q", "--bare", subSeed, "sub.git");
    const subUrl = pathToFileURL(join(srv, "sub.git")).href;
    git(seed, "-c", "protocol.file.allow=always", "submodule", "add", "-q", subUrl, "sub");
    git(seed, "commit", "-q", "-m", "add sub");
    git(seed, "push", "-q", bare, "main");
    git(wd, "pull", "-q", "--no-rebase", bare, "main");
    git(wd, "-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init");
    git(join(wd, "sub"), "remote", "set-url", "origin", "https://127.0.0.1:9/sub.git");
    git(wd, "config", "submodule.sub.url", "https://127.0.0.1:9/sub.git");
    writeFileSync(join(subSeed, "a.txt"), "2\n");
    git(subSeed, "commit", "-q", "-am", "s2");
    git(subSeed, "push", "-q", join(srv, "sub.git"), "main");
    git(join(seed, "sub"), "-c", "protocol.file.allow=always", "pull", "-q", "origin", "main");
    git(seed, "add", "sub");
    git(seed, "commit", "-q", "-m", "move sub");
    git(seed, "push", "-q", bare, "main");
    const result = await fetchThroughInjector({});
    expect(result.exit_code, result.stderr).toBe(0);
    expect(result.stderr).not.toContain("not allowed");
    expect(oid(wd, "refs/remotes/origin/main")).toBe(oid(bare, "main"));
  });
});
