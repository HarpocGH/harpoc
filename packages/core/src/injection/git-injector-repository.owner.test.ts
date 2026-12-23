import {
  chmodSync,
  chownSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import type { Stats } from "node:fs";
import { lstat, stat } from "node:fs/promises";
import { tmpdir, userInfo } from "node:os";
import { basename, dirname, join, sep } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { HEAD_REF, takesNonUtf8Name } from "./__fixtures__/git-suite.js";
import { assertRepositoryOwned } from "./git-injector-repository.js";
import type { ServedRepository } from "./git-injector-repository.js";

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, lstat: vi.fn(actual.lstat), stat: vi.fn(actual.stat) };
});
vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, userInfo: vi.fn(actual.userInfo) };
});

const actualFs = await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");
const actualOs = await vi.importActual<typeof import("node:os")>("node:os");

const WIN32 = process.platform === "win32";
const DARWIN = process.platform === "darwin";
const OWNER = "working_directory's repository belongs to another account";
const CHANGEABLE = "working_directory's repository can be changed by another account";
const NON_UTF8_NAMES = !WIN32 && takesNonUtf8Name("harpoc-git-owner-probe-");

type Call = "lstat" | "stat";

const foreignPaths: Record<Call, Set<string>> = { lstat: new Set(), stat: new Set() };
const refusedReads = new Map<string, string>();

/** The reading as another account's: `uid` one higher, the prototype kept. */
function asForeign(reading: Stats): Stats {
  return Object.assign(Object.create(Object.getPrototypeOf(reading) as object) as Stats, reading, {
    uid: reading.uid + 1,
  });
}

/** Every `lstat` (or `stat`) of `path` in this row answers its real reading as another account's. */
function foreign(path: string, call: Call = "lstat"): void {
  foreignPaths[call].add(path);
}

/** Every `lstat` of `path` in this row rejects with `code`. */
function refuseLstat(path: string, code: string): void {
  refusedReads.set(path, code);
}

function lstatPaths(root: string): string[] {
  return vi
    .mocked(lstat)
    .mock.calls.map(([path]) => String(path))
    .filter((path) => path === root || path.startsWith(`${root}${sep}`));
}

function statPaths(): string[] {
  return vi.mocked(stat).mock.calls.map(([path]) => String(path));
}

/** `dir` as a git directory: `0o755` with `HEAD`, `objects/`, `refs/` and a `0o644` `config`. */
function gitDirectory(dir: string): string {
  mkdirSync(join(dir, "objects"), { recursive: true });
  mkdirSync(join(dir, "refs"));
  writeFileSync(join(dir, "HEAD"), HEAD_REF);
  writeFileSync(join(dir, "config"), "");
  chmodSync(dir, 0o755);
  chmodSync(join(dir, "config"), 0o644);
  return dir;
}

/** `top`, `0o755`, holding a `.git` directory: the repository a plain clone makes. */
function repositoryAt(top: string): ServedRepository {
  mkdirSync(top, { recursive: true });
  chmodSync(top, 0o755);
  const entry = gitDirectory(join(top, ".git"));
  return { top, entry, gitDir: entry, gitDirNamed: null, commonDir: null, commonDirNamed: null };
}

/** The paths the judgement reads, in its order. */
function judgedPaths(repo: ServedRepository): string[] {
  return [
    repo.top,
    repo.entry,
    repo.gitDir,
    join(repo.gitDir, "config"),
    join(repo.gitDir, "config.worktree"),
    join(repo.gitDir, "commondir"),
    ...(repo.commonDir === null ? [] : [repo.commonDir, join(repo.commonDir, "config")]),
  ];
}

beforeEach(() => {
  vi.mocked(lstat).mockImplementation(async (path, options) => {
    const code = refusedReads.get(String(path));
    if (code !== undefined) throw Object.assign(new Error(code), { code });
    const reading = (await actualFs.lstat(path, options)) as Stats;
    return foreignPaths.lstat.has(String(path)) ? asForeign(reading) : reading;
  });
  vi.mocked(stat).mockImplementation(async (path, options) => {
    const reading = (await actualFs.stat(path, options)) as Stats;
    return foreignPaths.stat.has(String(path)) ? asForeign(reading) : reading;
  });
});

afterEach(() => {
  foreignPaths.lstat.clear();
  foreignPaths.stat.clear();
  refusedReads.clear();
  vi.mocked(lstat).mockReset();
  vi.mocked(stat).mockReset();
  vi.mocked(userInfo).mockReset();
  vi.restoreAllMocks();
});

describe.skipIf(WIN32)(
  "assertRepositoryOwned (POSIX only: on win32 git's own check stands in the owner's place)",
  () => {
    let root: string;
    let top: string;
    let repo: ServedRepository;

    beforeEach(() => {
      root = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-git-owner-")));
      top = join(root, "repo");
      repo = repositoryAt(top);
    });

    afterEach(() => {
      rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    });

    function written(path: string): string {
      writeFileSync(path, "");
      chmodSync(path, 0o644);
      return path;
    }

    /** A linked work tree's shape by hand: `E` names a second git directory in its `commondir`. */
    function linked(): ServedRepository {
      const commonDir = gitDirectory(join(root, "common"));
      writeFileSync(join(repo.gitDir, "commondir"), `${commonDir}\n`);
      chmodSync(join(repo.gitDir, "commondir"), 0o644);
      repo = { ...repo, commonDir, commonDirNamed: commonDir };
      return repo;
    }

    /** The fixture's top, `.git` and `config` handed to the account's own primary group. */
    function ownGroup(paths: readonly string[]): number {
      const gid = actualOs.userInfo().gid;
      for (const path of paths) chownSync(path, statSync(path).uid, gid);
      return gid;
    }

    it("the account's own repository is served, outside a daemon with six reads", async () => {
      await expect(assertRepositoryOwned(repo, false)).resolves.toBeUndefined();
      expect(lstatPaths(root)).toEqual([
        top,
        repo.entry,
        repo.gitDir,
        join(repo.gitDir, "config"),
        join(repo.gitDir, "config.worktree"),
        join(repo.gitDir, "commondir"),
      ]);
      expect(vi.mocked(stat)).toHaveBeenCalledTimes(0);
    });

    const FOREIGN: ReadonlyArray<readonly [string, () => string]> = [
      ["top", () => repo.top],
      [".git entry", () => repo.entry],
      ["git directory", () => repo.gitDir],
      ["config", () => join(repo.gitDir, "config")],
      ["config.worktree", () => written(join(repo.gitDir, "config.worktree"))],
      ["commondir file", () => written(join(repo.gitDir, "commondir"))],
      ["common directory", () => linked().commonDir as string],
      ["common directory's config", () => join(linked().commonDir as string, "config")],
    ];

    it.each(
      FOREIGN.flatMap(([label, make]) =>
        [false, true].map((daemon) => [label, daemon, make] as const),
      ),
    )(
      "another account's %s refuses, daemon %s: the owner's message, and no path after it is read",
      async (_label, daemon, make) => {
        const path = make();
        foreign(path);
        const err = await expectVaultError(
          () => assertRepositoryOwned(repo, daemon),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(OWNER);
        const judged = judgedPaths(repo);
        expect(lstatPaths(root)).toEqual(judged.slice(0, judged.indexOf(path) + 1));
      },
    );

    /** The gitfile shape by hand: the top's `.git` a file that names a git directory beside the tree. */
    function behindGitfile(): ServedRepository {
      const gitDir = gitDirectory(join(root, "separate"));
      const wt = join(root, "wt");
      mkdirSync(wt);
      chmodSync(wt, 0o755);
      const entry = written(join(wt, ".git"));
      writeFileSync(entry, `gitdir: ${gitDir}\n`);
      return { top: wt, entry, gitDir, gitDirNamed: gitDir, commonDir: null, commonDirNamed: null };
    }

    it.each([false, true])(
      "another account's git directory behind a gitfile, distinct from the entry, refuses, daemon %s: the top, the entry and the git directory are read, no path after them",
      async (daemon) => {
        const served = behindGitfile();
        await expect(assertRepositoryOwned(served, daemon)).resolves.toBeUndefined();
        vi.mocked(lstat).mockClear();

        foreign(served.gitDir);
        const err = await expectVaultError(
          () => assertRepositoryOwned(served, daemon),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(OWNER);
        expect(lstatPaths(root)).toEqual([served.top, served.entry, served.gitDir]);
      },
    );

    describe("a link is read itself and where it leads", () => {
      function linkedEntry(): ServedRepository {
        const gitDir = gitDirectory(join(root, "beside"));
        const linkedTop = join(root, "linked");
        mkdirSync(linkedTop);
        chmodSync(linkedTop, 0o755);
        symlinkSync(gitDir, join(linkedTop, ".git"));
        return {
          top: linkedTop,
          entry: join(linkedTop, ".git"),
          gitDir,
          gitDirNamed: null,
          commonDir: null,
          commonDirNamed: null,
        };
      }

      it.each([false, true])(
        "the entry a link to a directory beside the tree is served, stat called once, for the entry, daemon %s",
        async (daemon) => {
          const served = linkedEntry();
          await expect(assertRepositoryOwned(served, daemon)).resolves.toBeUndefined();
          expect(statPaths()).toEqual([served.entry]);
        },
      );

      it.each([false, true])(
        "the link's own reading another account's refuses, daemon %s",
        async (daemon) => {
          const served = linkedEntry();
          foreign(served.entry, "lstat");
          const err = await expectVaultError(
            () => assertRepositoryOwned(served, daemon),
            ErrorCode.INVALID_GIT_CONFIG,
          );
          expect(err.message).toBe(OWNER);
        },
      );

      it.each([false, true])(
        "what the link leads to another account's refuses, daemon %s",
        async (daemon) => {
          const served = linkedEntry();
          foreign(served.entry, "stat");
          const err = await expectVaultError(
            () => assertRepositoryOwned(served, daemon),
            ErrorCode.INVALID_GIT_CONFIG,
          );
          expect(err.message).toBe(OWNER);
          expect(statPaths()).toEqual([served.entry]);
        },
      );

      it.each([false, true])(
        "a config that is a link leading nowhere refuses, daemon %s",
        async (daemon) => {
          const config = join(repo.gitDir, "config");
          unlinkSync(config);
          symlinkSync(join(root, "gone"), config);
          const err = await expectVaultError(
            () => assertRepositoryOwned(repo, daemon),
            ErrorCode.INVALID_GIT_CONFIG,
          );
          expect(err.message).toBe(OWNER);
          expect(statPaths()).toEqual([config]);
        },
      );
    });

    describe("a path that cannot be read", () => {
      it.each([
        ["the git directory", "EACCES", () => repo.gitDir],
        ["config", "EACCES", () => join(repo.gitDir, "config")],
        ["the top", "ENOENT", () => repo.top],
      ] as const)(
        "%s answering %s refuses with the owner's message",
        async (_label, code, path) => {
          refuseLstat(path(), code);
          const err = await expectVaultError(
            () => assertRepositoryOwned(repo, false),
            ErrorCode.INVALID_GIT_CONFIG,
          );
          expect(err.message).toBe(OWNER);
        },
      );

      it.each(["ENOENT", "ENOTDIR"])("config answering %s is absent and served", async (code) => {
        refuseLstat(join(repo.gitDir, "config"), code);
        await expect(assertRepositoryOwned(repo, false)).resolves.toBeUndefined();
        await expect(assertRepositoryOwned(repo, true)).resolves.toBeUndefined();
      });
    });

    it("without geteuid the repository is refused", async () => {
      const geteuid = process.geteuid;
      process.geteuid = undefined;
      try {
        const err = await expectVaultError(
          () => assertRepositoryOwned(repo, false),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(OWNER);
      } finally {
        process.geteuid = geteuid;
      }
    });

    it.each([
      ["the top", "0757", 0o757, () => repo.top],
      ["the .git entry", "0757", 0o757, () => repo.entry],
      ["config", "0646", 0o646, () => join(repo.gitDir, "config")],
    ] as const)(
      "in a daemon a write bit for others refuses, outside one it does not: %s at %s",
      async (_label, _shown, mode, path) => {
        chmodSync(path(), mode);
        const err = await expectVaultError(
          () => assertRepositoryOwned(repo, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
        await expect(assertRepositoryOwned(repo, false)).resolves.toBeUndefined();
      },
    );

    it("in a daemon the group's write bit passes for the account's own primary group alone", async () => {
      const config = join(repo.gitDir, "config");
      const gid = ownGroup([top, repo.entry, config]);
      chmodSync(top, 0o775);
      chmodSync(repo.entry, 0o775);
      chmodSync(config, 0o664);
      await expect(assertRepositoryOwned(repo, true)).resolves.toBeUndefined();

      vi.mocked(userInfo).mockImplementation(() => ({ ...actualOs.userInfo(), gid: gid + 1 }));
      const another = await expectVaultError(
        () => assertRepositoryOwned(repo, true),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(another.message).toBe(CHANGEABLE);

      vi.mocked(userInfo).mockImplementation(() => {
        throw Object.assign(new Error("uv_os_get_passwd"), { code: "ERR_SYSTEM_ERROR" });
      });
      const none = await expectVaultError(
        () => assertRepositoryOwned(repo, true),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(none.message).toBe(CHANGEABLE);

      vi.mocked(userInfo).mockReset();
      vi.spyOn(process, "getegid").mockReturnValue(gid + 1);
      await expect(assertRepositoryOwned(repo, true)).resolves.toBeUndefined();
    });

    it("the owner's message wins over the bits", async () => {
      foreign(join(repo.gitDir, "config"));
      chmodSync(top, 0o777);
      const err = await expectVaultError(
        () => assertRepositoryOwned(repo, true),
        ErrorCode.INVALID_GIT_CONFIG,
      );
      expect(err.message).toBe(OWNER);
    });

    describe("in a daemon the directories above are walked", () => {
      function openParent(mode: number): string {
        const open = join(root, "open");
        mkdirSync(open);
        chmodSync(open, mode);
        return open;
      }

      /** `path` made a directory of the account's own, `0o755`. */
      function heldDirectory(path: string): string {
        mkdirSync(path);
        chmodSync(path, 0o755);
        return path;
      }

      async function expectRefusedInADaemonAlone(judged: ServedRepository): Promise<void> {
        const err = await expectVaultError(
          () => assertRepositoryOwned(judged, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
        await expect(assertRepositoryOwned(judged, false)).resolves.toBeUndefined();
      }

      it("a parent 0777 holding the repository refuses, outside a daemon it is served", async () => {
        const held = repositoryAt(join(openParent(0o777), "repo"));
        const err = await expectVaultError(
          () => assertRepositoryOwned(held, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
        await expect(assertRepositoryOwned(held, false)).resolves.toBeUndefined();
      });

      it("a parent 0777 holding a work tree whose git directory lies outside it refuses, outside a daemon it is served", async () => {
        const gitDir = gitDirectory(join(root, "outside.git"));
        const wt = join(openParent(0o777), "wt");
        mkdirSync(wt);
        chmodSync(wt, 0o755);
        writeFileSync(join(wt, ".git"), `gitdir: ${gitDir}\n`);
        chmodSync(join(wt, ".git"), 0o644);
        const held: ServedRepository = {
          top: wt,
          entry: join(wt, ".git"),
          gitDir,
          gitDirNamed: gitDir,
          commonDir: null,
          commonDirNamed: null,
        };
        const err = await expectVaultError(
          () => assertRepositoryOwned(held, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
        await expect(assertRepositoryOwned(held, false)).resolves.toBeUndefined();
      });

      it("a parent 0775 of the account's own group is served, and refused once userInfo answers another gid", async () => {
        const open = openParent(0o775);
        const gid = ownGroup([open]);
        const held = repositoryAt(join(open, "repo"));
        await expect(assertRepositoryOwned(held, true)).resolves.toBeUndefined();
        vi.mocked(userInfo).mockImplementation(() => ({ ...actualOs.userInfo(), gid: gid + 1 }));
        const err = await expectVaultError(
          () => assertRepositoryOwned(held, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
      });

      it("a repository that is itself a directory straight in the root-owned sticky /tmp is served", async () => {
        const sticky = realpathSync("/tmp");
        expect(statSync(sticky).mode & 0o1002).toBe(0o1002);
        const made = realpathSync(mkdtempSync(join(sticky, "harpoc-git-owner-tmp-")));
        try {
          const held: ServedRepository = {
            top: made,
            entry: gitDirectory(join(made, ".git")),
            gitDir: join(made, ".git"),
            gitDirNamed: null,
            commonDir: null,
            commonDirNamed: null,
          };
          await expect(assertRepositoryOwned(held, true)).resolves.toBeUndefined();
        } finally {
          rmSync(made, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        }
      });

      it("a git directory outside the top under a 0777 parent refuses, outside a daemon it is served", async () => {
        const gitDir = gitDirectory(join(openParent(0o777), "sep.git"));
        const wt = join(root, "wt");
        mkdirSync(wt);
        chmodSync(wt, 0o755);
        writeFileSync(join(wt, ".git"), `gitdir: ${gitDir}\n`);
        chmodSync(join(wt, ".git"), 0o644);
        const held: ServedRepository = {
          top: wt,
          entry: join(wt, ".git"),
          gitDir,
          gitDirNamed: gitDir,
          commonDir: null,
          commonDirNamed: null,
        };
        const err = await expectVaultError(
          () => assertRepositoryOwned(held, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
        await expect(assertRepositoryOwned(held, false)).resolves.toBeUndefined();
      });

      it("a common directory under a 0777 parent refuses, outside a daemon it is served", async () => {
        const commonDir = gitDirectory(join(openParent(0o777), "main.git"));
        const gitDir = join(root, "linked.git");
        mkdirSync(gitDir);
        chmodSync(gitDir, 0o755);
        writeFileSync(join(gitDir, "HEAD"), HEAD_REF);
        writeFileSync(join(gitDir, "commondir"), `${commonDir}\n`);
        chmodSync(join(gitDir, "commondir"), 0o644);
        const wt = join(root, "wt");
        mkdirSync(wt);
        chmodSync(wt, 0o755);
        writeFileSync(join(wt, ".git"), `gitdir: ${gitDir}\n`);
        chmodSync(join(wt, ".git"), 0o644);
        const held: ServedRepository = {
          top: wt,
          entry: join(wt, ".git"),
          gitDir,
          gitDirNamed: gitDir,
          commonDir,
          commonDirNamed: commonDir,
        };
        const err = await expectVaultError(
          () => assertRepositoryOwned(held, true),
          ErrorCode.INVALID_GIT_CONFIG,
        );
        expect(err.message).toBe(CHANGEABLE);
        await expect(assertRepositoryOwned(held, false)).resolves.toBeUndefined();
      });

      describe("and those above a linked path's target as the link spells it, which is no link", () => {
        interface LinkedPath {
          /** The path that becomes the link. */
          link: string;
          /** The last name of what the link leads to. */
          name: string;
          /** Makes what the link leads to at `target`. */
          place: (target: string) => void;
          /** The repository to judge, once the link is there. */
          served: () => ServedRepository;
        }

        /** A top whose `.git` becomes the link; the git directory is `gitDir`, else where the link leads. */
        function linkedEntry(
          name: string,
          place: (target: string) => void,
          gitDir?: string,
        ): LinkedPath {
          const linkedTop = heldDirectory(join(root, "linked"));
          const link = join(linkedTop, ".git");
          return {
            link,
            name,
            place,
            served: () => ({
              top: linkedTop,
              entry: link,
              gitDir: gitDir ?? realpathSync(link),
              gitDirNamed: gitDir ?? null,
              commonDir: null,
              commonDirNamed: null,
            }),
          };
        }

        const GIT_DIRECTORY_LINK = "the .git entry, a link to a git directory";
        const UNDER_0777 = "a target under a 0777 directory";

        const LINKED: ReadonlyArray<readonly [string, () => LinkedPath]> = [
          [GIT_DIRECTORY_LINK, () => linkedEntry("linked.git", gitDirectory)],
          [
            "the .git entry, a link to a gitfile",
            () => {
              const gitDir = gitDirectory(join(root, "sep.git"));
              return linkedEntry(
                "gitfile",
                (target) => {
                  writeFileSync(written(target), `gitdir: ${gitDir}\n`);
                },
                gitDir,
              );
            },
          ],
          [
            "the git directory's config",
            () => {
              const link = join(repo.gitDir, "config");
              unlinkSync(link);
              return { link, name: "config", place: written, served: () => repo };
            },
          ],
          [
            "config.worktree",
            () => ({
              link: join(repo.gitDir, "config.worktree"),
              name: "config.worktree",
              place: written,
              served: () => repo,
            }),
          ],
          [
            "the commondir file",
            () => {
              const commonDir = gitDirectory(join(root, "common"));
              return {
                link: join(repo.gitDir, "commondir"),
                name: "commondir",
                place: (target) => {
                  writeFileSync(written(target), `${commonDir}\n`);
                },
                served: () => ({ ...repo, commonDir, commonDirNamed: commonDir }),
              };
            },
          ],
          [
            "the common directory's config",
            () => {
              const served = linked();
              const link = join(served.commonDir as string, "config");
              unlinkSync(link);
              return { link, name: "config", place: written, served: () => served };
            },
          ],
        ];

        /** Makes the target through `place` and answers the spelling the link gets. */
        type Spelling = (link: string, name: string, place: (target: string) => void) => string;

        const REFUSED: ReadonlyArray<readonly [string, Spelling]> = [
          [
            UNDER_0777,
            (_link, name, place) => {
              const target = join(openParent(0o777), name);
              place(target);
              return target;
            },
          ],
          [
            "a link to a link whose final target is held",
            (_link, name, place) => {
              const store = heldDirectory(join(root, "store"));
              place(join(store, name));
              const hop = join(store, "hop");
              symlinkSync(join(store, name), hop);
              return hop;
            },
          ],
          [
            "a target spelled through a linked directory, <held>/alias/<name>",
            (_link, name, place) => {
              const real = heldDirectory(join(root, "real"));
              place(join(real, name));
              const store = heldDirectory(join(root, "store"));
              symlinkSync(real, join(store, "alias"));
              return join(store, "alias", name);
            },
          ],
          [
            "a target spelled through a linked directory and a doubled separator, <held>/alias//<name>",
            (_link, name, place) => {
              const real = heldDirectory(join(root, "real"));
              place(join(real, name));
              const store = heldDirectory(join(root, "store"));
              symlinkSync(real, join(store, "alias"));
              return [store, "alias", "", name].join(sep);
            },
          ],
          [
            "a target spelled <held>/alias/../real/<name>, <held>/real/<name> there too",
            (_link, name, place) => {
              const store = heldDirectory(join(root, "store"));
              place(join(heldDirectory(join(store, "real")), name));
              const elsewhere = heldDirectory(join(store, "elsewhere"));
              place(join(heldDirectory(join(elsewhere, "real")), name));
              symlinkSync(heldDirectory(join(elsewhere, "inner")), join(store, "alias"));
              return [store, "alias", "..", "real", name].join(sep);
            },
          ],
        ];

        const SERVED: ReadonlyArray<readonly [string, Spelling]> = [
          [
            "a relative target, ../store/<name>",
            (link, name, place) => {
              place(join(heldDirectory(join(dirname(link), "..", "store")), name));
              return ["..", "store", name].join(sep);
            },
          ],
          [
            "an absolute target",
            (_link, name, place) => {
              const target = join(heldDirectory(join(root, "store")), name);
              place(target);
              return target;
            },
          ],
        ];

        function linkedBy(make: () => LinkedPath, spelling: Spelling): ServedRepository {
          const { link, name, place, served } = make();
          symlinkSync(spelling(link, name, place), link);
          return served();
        }

        it.each(
          REFUSED.flatMap(([kind, spelling]) =>
            LINKED.map(
              ([path, make]) =>
                [
                  kind,
                  path,
                  kind === UNDER_0777 && path === GIT_DIRECTORY_LINK
                    ? " (no pin of the target's walk: the target is the git directory, whose 0777 parent the walk above its config refuses already)"
                    : "",
                  spelling,
                  make,
                ] as const,
            ),
          ),
        )(
          "%s refuses in a daemon, outside one it is served: %s%s",
          async (_kind, _path, _note, spelling, make) => {
            await expectRefusedInADaemonAlone(linkedBy(make, spelling));
          },
        );

        it.each([sep, `${sep}${sep}`])(
          "the .git entry linked to <held>/hop%s, hop a link to a held git directory, refuses in a daemon, outside one it is served",
          async (trailing) => {
            const entry = linkedEntry("real.git", gitDirectory);
            const store = heldDirectory(join(root, "store"));
            const hop = join(store, "hop");
            symlinkSync(gitDirectory(join(store, "real.git")), hop);
            symlinkSync(`${hop}${trailing}`, entry.link);
            await expectRefusedInADaemonAlone(entry.served());
          },
        );

        it("the .git entry linked to <held>/hop/, hop a link to <0777>/hop2 and hop2 one to a held git directory, refuses in a daemon, outside one it is served", async () => {
          const entry = linkedEntry("real.git", gitDirectory);
          const store = heldDirectory(join(root, "store"));
          const hop2 = join(openParent(0o777), "hop2");
          symlinkSync(gitDirectory(join(store, "real.git")), hop2);
          const hop = join(store, "hop");
          symlinkSync(hop2, hop);
          symlinkSync(`${hop}${sep}`, entry.link);
          await expectRefusedInADaemonAlone(entry.served());
        });

        it.each([sep, `${sep}${sep}`])(
          "the .git entry linked to <held>/real.git%s, no further link, is served in a daemon and outside one",
          async (trailing) => {
            const entry = linkedEntry("real.git", gitDirectory);
            const real = gitDirectory(join(heldDirectory(join(root, "store")), "real.git"));
            symlinkSync(`${real}${trailing}`, entry.link);
            const judged = entry.served();
            await expect(assertRepositoryOwned(judged, true)).resolves.toBeUndefined();
            await expect(assertRepositoryOwned(judged, false)).resolves.toBeUndefined();
          },
        );

        it("a target lstat cannot read refuses in a daemon, outside one it is served", async () => {
          const config = join(repo.gitDir, "config");
          unlinkSync(config);
          const target = written(join(heldDirectory(join(root, "store")), "config"));
          symlinkSync(target, config);
          refuseLstat(target, "EACCES");
          await expectRefusedInADaemonAlone(repo);
        });

        /** The suite's repository, its `config` a link to `config` in a directory made in `/private/tmp`, spelled through `parent`. */
        async function configLinkedThrough(
          parent: "/tmp" | "/private/tmp",
          judge: (judged: ServedRepository) => Promise<void>,
        ): Promise<void> {
          expect(lstatSync("/tmp").isSymbolicLink()).toBe(true);
          expect(realpathSync("/tmp")).toBe("/private/tmp");
          const made = mkdtempSync("/private/tmp/harpoc-git-owner-tmp-");
          try {
            written(join(made, "config"));
            const config = join(repo.gitDir, "config");
            unlinkSync(config);
            symlinkSync(join(parent, basename(made), "config"), config);
            await judge(repo);
          } finally {
            rmSync(made, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
          }
        }

        it.runIf(DARWIN)(
          "config linked to a file under /private/tmp that the link spells /tmp/<directory>/config refuses in a daemon, outside one it is served (macOS only, where /tmp is a link to private/tmp)",
          async () => {
            await configLinkedThrough("/tmp", expectRefusedInADaemonAlone);
          },
        );

        it.runIf(DARWIN)(
          "config linked to the same file spelled /private/tmp/<directory>/config is served in a daemon and outside one (macOS only, where /tmp is a link to private/tmp)",
          async () => {
            await configLinkedThrough("/private/tmp", async (judged) => {
              await expect(assertRepositoryOwned(judged, true)).resolves.toBeUndefined();
              await expect(assertRepositoryOwned(judged, false)).resolves.toBeUndefined();
            });
          },
        );

        it.skipIf(!NON_UTF8_NAMES)(
          "a target spelled in bytes that are no UTF-8 refuses in a daemon, outside one it is served, though its U+FFFD spelling is held too (skipped where the temporary directory's file system refuses a name that is no UTF-8)",
          async () => {
            const config = join(repo.gitDir, "config");
            unlinkSync(config);
            const store = heldDirectory(join(root, "store"));
            written(join(heldDirectory(join(store, "\uFFFD")), "config"));
            const raw = Buffer.concat([Buffer.from(`${store}${sep}`), Buffer.from([0xff])]);
            mkdirSync(raw);
            chmodSync(raw, 0o755);
            const target = Buffer.concat([raw, Buffer.from(`${sep}config`)]);
            writeFileSync(target, "");
            chmodSync(target, 0o644);
            symlinkSync(target, config);
            await expectRefusedInADaemonAlone(repo);
          },
        );

        it.each(
          SERVED.flatMap(([kind, spelling]) =>
            LINKED.map(([path, make]) => [kind, path, spelling, make] as const),
          ),
        )(
          "%s under held directories is served in a daemon and outside one: %s",
          async (_kind, _path, spelling, make) => {
            const linkedRepo = linkedBy(make, spelling);
            await expect(assertRepositoryOwned(linkedRepo, true)).resolves.toBeUndefined();
            await expect(assertRepositoryOwned(linkedRepo, false)).resolves.toBeUndefined();
          },
        );
      });

      describe("and those of a gitfile's and a commondir's path as spelled, which is no link", () => {
        /** A top `<root>/wt` of the account's own whose `.git` is a gitfile naming `named`, which resolves to `gitDir`. */
        function behindGitfileNamed(named: string, gitDir: string): ServedRepository {
          const wt = heldDirectory(join(root, "wt"));
          const entry = written(join(wt, ".git"));
          writeFileSync(entry, `gitdir: ${named}\n`);
          return {
            top: wt,
            entry,
            gitDir,
            gitDirNamed: named,
            commonDir: null,
            commonDirNamed: null,
          };
        }

        /** The suite's repository whose git directory's `commondir` names `named`, which resolves to `commonDir`. */
        function commondirNamed(named: string, commonDir: string): ServedRepository {
          const file = written(join(repo.gitDir, "commondir"));
          writeFileSync(file, `${named}\n`);
          return { ...repo, commonDir, commonDirNamed: named };
        }

        /** `<root>/store/alias` a link to `<root>/real`, both held: `<root>/real/<name>` made a git directory, and its spelling through the link. */
        function throughLinkedDirectory(name: string): { named: string; resolved: string } {
          const real = heldDirectory(join(root, "real"));
          const resolved = gitDirectory(join(real, name));
          const store = heldDirectory(join(root, "store"));
          symlinkSync(real, join(store, "alias"));
          return { named: join(store, "alias", name), resolved };
        }

        /** `<root>/store/<name>` a link to the held git directory `<root>/store/real-<name>`. */
        function lastNameLinked(name: string): { named: string; resolved: string } {
          const store = heldDirectory(join(root, "store"));
          const resolved = gitDirectory(join(store, `real-${name}`));
          symlinkSync(resolved, join(store, name));
          return { named: join(store, name), resolved };
        }

        const SPELLED_REFUSED: ReadonlyArray<readonly [string, () => ServedRepository]> = [
          [
            "a gitfile's path through a linked directory, <held>/alias/sep.git, every directory it reaches held",
            () => {
              const { named, resolved } = throughLinkedDirectory("sep.git");
              return behindGitfileNamed(named, resolved);
            },
          ],
          [
            "a gitfile's path whose last name is a link to a held git directory",
            () => {
              const { named, resolved } = lastNameLinked("sep.git");
              return behindGitfileNamed(named, resolved);
            },
          ],
          [
            "a commondir's path through a linked directory, <held>/alias/common, every directory it reaches held",
            () => {
              const { named, resolved } = throughLinkedDirectory("common");
              return commondirNamed(named, resolved);
            },
          ],
          [
            "a commondir's path whose last name is a link to a held common directory",
            () => {
              const { named, resolved } = lastNameLinked("common");
              return commondirNamed(named, resolved);
            },
          ],
          [
            "a gitfile's path that climbs with .. out of a 0777 directory, <0777>/../sep.git",
            () => {
              const gitDir = gitDirectory(join(root, "sep.git"));
              return behindGitfileNamed([openParent(0o777), "..", "sep.git"].join(sep), gitDir);
            },
          ],
        ];

        it.each(SPELLED_REFUSED)(
          "%s refuses in a daemon, outside one it is served",
          async (_label, make) => {
            await expectRefusedInADaemonAlone(make());
          },
        );

        const SPELLED_SERVED: ReadonlyArray<readonly [string, () => ServedRepository]> = [
          [
            "a gitfile's path with . and .. inside held directories, <held>/wt/../store/./sep.git",
            () => {
              const gitDir = gitDirectory(join(heldDirectory(join(root, "store")), "sep.git"));
              return behindGitfileNamed(
                [join(root, "wt"), "..", "store", ".", "sep.git"].join(sep),
                gitDir,
              );
            },
          ],
          [
            "a commondir's path with . and .. inside held directories, <git directory>/./../../common.git",
            () => {
              const commonDir = gitDirectory(join(root, "common.git"));
              return commondirNamed(
                [repo.gitDir, ".", "..", "..", "common.git"].join(sep),
                commonDir,
              );
            },
          ],
        ];

        it.each(SPELLED_SERVED)(
          "%s is served in a daemon and outside one",
          async (_label, make) => {
            const judged = make();
            await expect(assertRepositoryOwned(judged, true)).resolves.toBeUndefined();
            await expect(assertRepositoryOwned(judged, false)).resolves.toBeUndefined();
          },
        );
      });
    });
  },
);

it.runIf(WIN32)(
  "on win32 nothing is read: a repository of paths that do not exist resolves, daemon or not",
  async () => {
    const absent = join(tmpdir(), "harpoc-git-owner-absent-0b6c2e");
    const repo: ServedRepository = {
      top: absent,
      entry: join(absent, ".git"),
      gitDir: join(absent, ".git"),
      gitDirNamed: join(absent, ".git"),
      commonDir: join(absent, "common"),
      commonDirNamed: join(absent, "common"),
    };
    await expect(assertRepositoryOwned(repo, false)).resolves.toBeUndefined();
    await expect(assertRepositoryOwned(repo, true)).resolves.toBeUndefined();
    expect(vi.mocked(lstat)).toHaveBeenCalledTimes(0);
    expect(vi.mocked(stat)).toHaveBeenCalledTimes(0);
  },
);
