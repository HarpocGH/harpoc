import { existsSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { MockInstance } from "vitest";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { ProcessAction, ProcessResult } from "@harpoc/shared";
import { ErrorCode, MAX_PROCESS_OUTPUT_BYTES, vaultText } from "@harpoc/shared";
import type { AuditLogger } from "../audit/audit-logger.js";
import { controlledPathDirs, resolveExecutable } from "./allowlist.js";
import { forceFsIsolationUnavailableForTests } from "./fs-isolation.js";
import { forceNetworkIsolationUnavailableForTests } from "./network-isolation.js";
import { ProcessInjector } from "./process-injector.js";
import { copiesOf, expectAbsent, expectVaultError } from "@harpoc/test-utils";

const NODE = process.execPath;
const SECRET = "sk-supersecret-abcdef123456";
const GIT_PATH = resolveExecutable("git", controlledPathDirs());

const injector = new ProcessInjector(null);

function nodeAction(script: string, overrides: Partial<ProcessAction> = {}): ProcessAction {
  return {
    type: "process",
    command: NODE,
    args: ["-e", script],
    env_var: "SECRET",
    ...overrides,
  };
}

function run(
  action: ProcessAction,
  policy: { command_allowlist: string[]; env_allowlist: string[] } = {
    command_allowlist: [NODE],
    env_allowlist: [],
  },
  secret = SECRET,
): Promise<ProcessResult> {
  return injector.executeWithSecret(action, new Uint8Array(Buffer.from(secret, "utf8")), policy);
}

describe("ProcessInjector — env injection & output", () => {
  it("injects the credential as an environment variable", async () => {
    // Child writes a marker proving the env var is set (without echoing the value).
    const result = await run(
      nodeAction(`process.stdout.write(process.env.SECRET ? "SET" : "UNSET")`),
    );
    expect(result.type).toBe("process");
    expect(result.exit_code).toBe(0);
    expect(result.stdout).toBe("SET");
  });

  it("captures stdout and returns the exit code", async () => {
    const result = await run(nodeAction(`process.stdout.write("hello"); process.exit(3)`));
    expect(result.stdout).toBe("hello");
    expect(result.exit_code).toBe(3);
  });

  it("captures stderr", async () => {
    const result = await run(nodeAction(`process.stderr.write("oops")`));
    expect(result.stderr).toBe("oops");
  });
});

describe("ProcessInjector — output sanitization", () => {
  it("redacts the raw credential echoed to stdout", async () => {
    const result = await run(nodeAction(`process.stdout.write(process.env.SECRET)`));
    expectAbsent(result.stdout, SECRET);
    expect(result.stdout).toContain("[REDACTED]");
  });

  it("redacts a base64-encoded echo of the exact value (raises to L3)", async () => {
    const result = await run(
      nodeAction(`process.stdout.write(Buffer.from(process.env.SECRET).toString("base64"))`),
    );
    const b64 = Buffer.from(SECRET, "utf8").toString("base64");
    expectAbsent(result.stdout, b64);
    expect(result.stdout).toContain("[REDACTED]");
  });
});

describe("ProcessInjector — no shell (L2/L3 separation)", () => {
  it("passes args as data, never through a shell", async () => {
    // If a shell ran, $(...) would expand. With shell:false it stays literal.
    const result = await run(
      nodeAction(`process.stdout.write(process.argv[process.argv.length - 1])`, {
        args: [
          "-e",
          `process.stdout.write(process.argv[process.argv.length - 1])`,
          "$(echo pwned)",
        ],
      }),
    );
    expect(result.stdout).toBe("$(echo pwned)");
  });

  it("delivers every metacharacter-laden argument verbatim as exactly one argv entry and executes none of them", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harpoc-argv-canary-"));
    const keep = join(dir, "keep");
    writeFileSync(keep, "k");
    const canary = join(dir, "canary");
    const META = [
      `; rm -rf ${keep}`,
      "$(id)",
      "`id`",
      `$(echo pwned > ${canary})`,
      `\`echo pwned > ${canary}\``,
      `&& echo pwned > ${canary}`,
      `| echo pwned > ${canary}`,
      `& echo pwned > ${canary}`,
      "%PATH% ^& echo x",
      `"; echo pwned > ${canary}; "`,
      'a\\"b',
      "trailing\\",
      "",
      "two words",
    ];
    try {
      const script = "process.stdout.write(JSON.stringify(process.argv.slice(1)))";
      const result = await run(nodeAction(script, { args: ["-e", script, ...META] }));
      expect(existsSync(canary)).toBe(false);
      expect(existsSync(keep)).toBe(true);
      expect(JSON.parse(result.stdout)).toEqual(META);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });
});

describe("ProcessInjector — clean environment", () => {
  const MARKER = "HARPOC_LEAK_MARKER";

  afterEach(() => {
    Reflect.deleteProperty(process.env, MARKER);
  });

  it("does not inherit non-allowlisted vault environment variables", async () => {
    process.env[MARKER] = "LEAKED";
    const result = await run(
      nodeAction(`process.stdout.write(process.env.${MARKER} ? "PRESENT" : "ABSENT")`),
    );
    expect(result.stdout).toBe("ABSENT");
  });

  it("passes through allowlisted environment variables", async () => {
    process.env[MARKER] = "OK";
    const result = await run(
      nodeAction(`process.stdout.write(process.env.${MARKER} || "ABSENT")`),
      { command_allowlist: [NODE], env_allowlist: [MARKER] },
    );
    expect(result.stdout).toBe("OK");
  });

  it("always provides PATH for command resolution", async () => {
    const result = await run(
      nodeAction(`process.stdout.write(process.env.PATH ? "HASPATH" : "NOPATH")`),
    );
    expect(result.stdout).toBe("HASPATH");
  });
});

describe("ProcessInjector — command allowlist", () => {
  it("denies by default when the allowlist is empty", async () => {
    await expect(
      run(nodeAction(`process.stdout.write("x")`), { command_allowlist: [], env_allowlist: [] }),
    ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
  });

  it("denies a command not in the allowlist", async () => {
    await expectVaultError(
      () =>
        run(nodeAction(`process.stdout.write("x")`), {
          command_allowlist: ["some-other-binary"],
          env_allowlist: [],
        }),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );
  });

  it("a refused use reads the value's text through a view: no Buffer.from took the value", async () => {
    const value = new TextEncoder().encode(SECRET);
    const from: MockInstance<typeof Buffer.from> = vi.spyOn(Buffer, "from");
    try {
      await expectVaultError(
        () =>
          injector.executeWithSecret(nodeAction(`process.stdout.write("x")`), value, {
            command_allowlist: [],
            env_allowlist: [],
          }),
        ErrorCode.COMMAND_NOT_ALLOWED,
      );

      expect(copiesOf(from, value)).toHaveLength(0);
    } finally {
      from.mockRestore();
    }
  });
});

describe("ProcessInjector — resource bounds", () => {
  it("kills a process that exceeds the timeout", async () => {
    const result = await run(nodeAction(`setTimeout(() => {}, 60000)`, { timeout_ms: 200 }));
    expect(result.timed_out).toBe(true);
    expect(result.error).toBe(ErrorCode.PROCESS_TIMEOUT);
    expect(result.exit_code).toBeNull();
  });

  it("truncates output that exceeds the cap", async () => {
    const result = await run(
      nodeAction(`process.stdout.write(Buffer.alloc(1200000, 65).toString())`),
    );
    expect(result.truncated).toBe(true);
    expect(Buffer.byteLength(result.stdout)).toBe(MAX_PROCESS_OUTPUT_BYTES);
  });

  it("truncates stderr that exceeds the cap at exactly the cap", async () => {
    const result = await run(
      nodeAction(`process.stderr.write(Buffer.alloc(1200000, 66).toString())`),
    );
    expect(result.truncated).toBe(true);
    expect(Buffer.byteLength(result.stderr)).toBe(MAX_PROCESS_OUTPUT_BYTES);
  });
});

describe("ProcessInjector — config validation", () => {
  it("a missing working_directory is refused with the git context's message, naming no path", async () => {
    const err = await expectVaultError(
      () =>
        run(nodeAction(`process.stdout.write("x")`, { working_directory: "/no/such/dir/xyz123" })),
      ErrorCode.INVALID_PROCESS_CONFIG,
    );
    expect(err.message).toBe("working_directory does not exist");
  });

  it("a file as working_directory is refused `working_directory is not a directory`", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-proc-cwd-file-")));
    try {
      const file = join(dir, "not-a-directory");
      writeFileSync(file, "x");
      const err = await expectVaultError(
        () => run(nodeAction(`process.stdout.write("x")`, { working_directory: file })),
        ErrorCode.INVALID_PROCESS_CONFIG,
      );
      expect(err.message).toBe("working_directory is not a directory");
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("runs the child in working_directory: the cwd it prints is that directory", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harpoc-proc-cwd-")));
    try {
      const result = await run(
        nodeAction(`process.stdout.write(process.cwd())`, { working_directory: dir }),
      );
      expect(result.exit_code).toBe(0);
      expect(realpathSync(result.stdout)).toBe(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });
});

describe("ProcessInjector — network isolation (§4.5.3 layer 4)", () => {
  afterEach(() => forceNetworkIsolationUnavailableForTests(null));

  it("refuses fail-closed and audits when the platform cannot deliver isolation", async () => {
    forceNetworkIsolationUnavailableForTests(vaultText`forced for test`);
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    await expect(
      audited.executeWithSecret(
        nodeAction(`process.stdout.write("ran")`),
        new Uint8Array(Buffer.from(SECRET, "utf8")),
        { command_allowlist: [NODE], env_allowlist: [], network_isolation: true },
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "secret.use",
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.NETWORK_ISOLATION_UNAVAILABLE,
          network_isolation: true,
        }),
      }),
    );
  });

  it("audits network_isolation: false on an ordinary spawn", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    const result = await audited.executeWithSecret(
      nodeAction(`process.exit(0)`),
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    expect(result.exit_code).toBe(0);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ network_isolation: false }),
      }),
    );
  });
});

describe("ProcessInjector — filesystem isolation (§4.5.3 layer 4)", () => {
  // The refusal must land BEFORE any process exists — the child here would
  // create the marker directory, so its absence is the pre-spawn proof.
  let fsTmpRoot: string;

  beforeAll(() => {
    fsTmpRoot = mkdtempSync(join(tmpdir(), "harpoc-fs-iso-"));
  });

  afterEach(() => {
    forceFsIsolationUnavailableForTests(null);
    rmSync(join(fsTmpRoot, "marker"), {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 100,
    });
  });

  afterAll(() => {
    rmSync(fsTmpRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("refuses fail-closed before any spawn and audits when the platform cannot deliver isolation", async () => {
    forceFsIsolationUnavailableForTests(vaultText`forced by test`);
    const marker = join(fsTmpRoot, "marker");
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    await expect(
      audited.executeWithSecret(
        nodeAction(`require("node:fs").mkdirSync(${JSON.stringify(marker)})`),
        new Uint8Array(Buffer.from(SECRET, "utf8")),
        { command_allowlist: [NODE], env_allowlist: [], fs_isolation: true },
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.FS_ISOLATION_UNAVAILABLE });
    expect(existsSync(marker)).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "secret.use",
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.FS_ISOLATION_UNAVAILABLE,
          fs_isolation: true,
        }),
      }),
    );
  });

  it("audits fs_isolation: false on an ordinary spawn", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    const result = await audited.executeWithSecret(
      nodeAction(`process.exit(0)`),
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    expect(result.exit_code).toBe(0);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ fs_isolation: false }),
      }),
    );
  });
});

describe("ProcessInjector — dedicated-context binaries", () => {
  // The Git and SSH contexts must allowlist their binary, and command_allowlist
  // is context-agnostic — so the process context, which inspects no argument,
  // could re-spawn git/ssh and bypass the vault's own hardening for them.
  let tmpRoot: string;

  beforeAll(() => {
    tmpRoot = mkdtempSync(join(tmpdir(), "harpoc-dedicated-"));
  });

  afterEach(() => {
    rmSync(join(tmpRoot, "marker"), {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 100,
    });
  });

  afterAll(() => {
    rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("refuses git in the process context and audits the denial", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    await expect(
      audited.executeWithSecret(
        { type: "process", command: "git", args: ["--version"], env_var: "SECRET" },
        new Uint8Array(Buffer.from(SECRET, "utf8")),
        { command_allowlist: ["git"], env_allowlist: [] },
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.DEDICATED_CONTEXT_REQUIRED, statusCode: 403 });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "secret.use",
        success: false,
        detail: expect.objectContaining({
          context: "process",
          error: ErrorCode.DEDICATED_CONTEXT_REQUIRED,
        }),
      }),
    );
  });

  // A file named ssh is enough: the classification reads the resolved basename,
  // and the refusal lands before any spawn, so the stub is never executed.
  it("refuses ssh in the process context and audits the denial", async () => {
    const ssh = join(tmpRoot, process.platform === "win32" ? "ssh.exe" : "ssh");
    writeFileSync(ssh, "");
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    const err = await expectVaultError(
      () =>
        audited.executeWithSecret(
          {
            type: "process",
            command: ssh,
            args: ["-oProxyCommand=whoami", "host"],
            env_var: "SECRET",
          },
          new Uint8Array(Buffer.from(SECRET, "utf8")),
          { command_allowlist: [ssh], env_allowlist: [] },
          "secret-1",
        ),
      ErrorCode.DEDICATED_CONTEXT_REQUIRED,
    );
    expect(err.statusCode).toBe(403);
    expect(err.message).toMatch(/action\.type 'ssh'/);
    expect(log).toHaveBeenCalledOnce();
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: "secret.use",
        secretId: "secret-1",
        success: false,
        detail: expect.objectContaining({
          context: "process",
          error: ErrorCode.DEDICATED_CONTEXT_REQUIRED,
        }),
      }),
    );
  });

  it.each([
    ["sftp", ["-oProxyCommand=whoami", "host"], /action\.type 'sftp'/],
    ["docker", ["run", "--rm", "-v", "/:/host", "alpine"], /action\.type 'docker_registry'/],
  ] as const)(
    "refuses %s in the process context and audits the denial",
    async (name, args, hint) => {
      const stub = join(tmpRoot, process.platform === "win32" ? `${name}.exe` : name);
      writeFileSync(stub, "");
      const log = vi.fn();
      const audited = new ProcessInjector({ log } as unknown as AuditLogger);
      const err = await expectVaultError(
        () =>
          audited.executeWithSecret(
            { type: "process", command: stub, args: [...args], env_var: "SECRET" },
            new Uint8Array(Buffer.from(SECRET, "utf8")),
            { command_allowlist: [stub], env_allowlist: [] },
            "secret-1",
          ),
        ErrorCode.DEDICATED_CONTEXT_REQUIRED,
      );
      expect(err.statusCode).toBe(403);
      expect(err.message).toMatch(hint);
      expect(log).toHaveBeenCalledOnce();
      expect(log).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "secret.use",
          secretId: "secret-1",
          success: false,
          detail: expect.objectContaining({
            context: "process",
            error: ErrorCode.DEDICATED_CONTEXT_REQUIRED,
          }),
        }),
      );
    },
  );

  it("names the context the caller must use instead", async () => {
    const err = await expectVaultError(
      () =>
        run(
          { type: "process", command: "git", args: [], env_var: "SECRET" },
          { command_allowlist: ["git"], env_allowlist: [] },
        ),
      ErrorCode.DEDICATED_CONTEXT_REQUIRED,
    );
    expect(err.message).toMatch(/action\.type 'git'/);
  });

  // Permanent pin of the alias exploit shape: `git -c alias.x=!<command>` executes
  // an arbitrary command with the credential in its environment. The refusal must
  // land BEFORE any spawn — the absent marker directory is the proof.
  it("refuses the git alias-alias exploit shape without spawning anything", async () => {
    const marker = join(tmpRoot, "marker");
    await expect(
      run(
        {
          type: "process",
          command: "git",
          args: ["-c", `alias.x=!mkdir "${marker}"`, "x"],
          env_var: "SECRET",
        },
        { command_allowlist: ["git"], env_allowlist: [] },
      ),
    ).rejects.toMatchObject({ code: ErrorCode.DEDICATED_CONTEXT_REQUIRED });
    expect(existsSync(marker)).toBe(false);
  });

  // Skips on win32 (creating a symlink needs Developer Mode or elevation) and on a host with no
  // git to alias; the Linux and macOS legs run it — git is tier-required there.
  it.skipIf(process.platform === "win32" || GIT_PATH === null)(
    "refuses a symlink that resolves to git (resolved path is what is classified)",
    async () => {
      const link = join(tmpRoot, "not-git");
      rmSync(link, { force: true });
      symlinkSync(GIT_PATH as string, link);
      try {
        await expect(
          run(
            { type: "process", command: link, args: ["--version"], env_var: "SECRET" },
            { command_allowlist: [link], env_allowlist: [] },
          ),
        ).rejects.toMatchObject({ code: ErrorCode.DEDICATED_CONTEXT_REQUIRED });
      } finally {
        rmSync(link, { force: true });
      }
    },
  );

  // Skips on win32: creating a symlink needs Developer Mode or elevation there.
  it.skipIf(process.platform === "win32").each(["docker", "sftp"])(
    "refuses a link named %s that resolves to another binary",
    async (name) => {
      const dir = realpathSync(mkdtempSync(join(tmpRoot, "link-")));
      try {
        const marker = join(dir, "marker");
        const multi = join(dir, "multi");
        const link = join(dir, name);
        writeFileSync(multi, `#!/bin/sh\nmkdir "${marker}"\n`, { mode: 0o755 });
        symlinkSync(multi, link);
        const log = vi.fn();
        const audited = new ProcessInjector({ log } as unknown as AuditLogger);
        const err = await expectVaultError(
          () =>
            audited.executeWithSecret(
              { type: "process", command: link, args: [], env_var: "SECRET" },
              new Uint8Array(Buffer.from(SECRET, "utf8")),
              { command_allowlist: [link], env_allowlist: [] },
              "secret-1",
            ),
          ErrorCode.DEDICATED_CONTEXT_REQUIRED,
        );
        expect(err.message).toMatch(new RegExp(`^'${name}' has a dedicated injection context`));
        expect(log).toHaveBeenCalledOnce();
        expect(log).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: "secret.use",
            secretId: "secret-1",
            success: false,
            detail: expect.objectContaining({
              context: "process",
              error: ErrorCode.DEDICATED_CONTEXT_REQUIRED,
            }),
          }),
        );
        expect(existsSync(marker)).toBe(false);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  // Skips on win32: creating a symlink needs Developer Mode or elevation there.
  it.skipIf(process.platform === "win32").each([
    ["refuses the target of a link the allowlist names docker", "docker", "multi"],
    ["refuses another link to the target of an entry named docker", "docker", "other"],
    ["refuses the target of a link the allowlist names sftp", "sftp", "multi"],
    ["refuses another link to the target of an entry named sftp", "sftp", "other"],
  ] as const)("%s", async (_title, name, requested) => {
    const dir = realpathSync(mkdtempSync(join(tmpRoot, "entry-")));
    try {
      const marker = join(dir, "marker");
      const multi = join(dir, "multi");
      const link = join(dir, name);
      writeFileSync(multi, `#!/bin/sh\nmkdir "${marker}"\n`, { mode: 0o755 });
      symlinkSync(multi, link);
      symlinkSync(multi, join(dir, "other"));
      const log = vi.fn();
      const audited = new ProcessInjector({ log } as unknown as AuditLogger);
      const err = await expectVaultError(
        () =>
          audited.executeWithSecret(
            { type: "process", command: join(dir, requested), args: [], env_var: "SECRET" },
            new Uint8Array(Buffer.from(SECRET, "utf8")),
            { command_allowlist: [link], env_allowlist: [] },
            "secret-1",
          ),
        ErrorCode.DEDICATED_CONTEXT_REQUIRED,
      );
      expect(err.message).toMatch(new RegExp(`^'${name}' has a dedicated injection context`));
      expect(log).toHaveBeenCalledOnce();
      expect(log).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "secret.use",
          secretId: "secret-1",
          success: false,
          detail: expect.objectContaining({
            context: "process",
            error: ErrorCode.DEDICATED_CONTEXT_REQUIRED,
          }),
        }),
      );
      expect(existsSync(marker)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  // Skips on win32: creating a symlink needs Developer Mode or elevation there.
  it.skipIf(process.platform === "win32")(
    "runs a command no dedicated-named entry resolves to",
    async () => {
      const dir = realpathSync(mkdtempSync(join(tmpRoot, "entry-")));
      try {
        const marker = join(dir, "marker");
        const multi = join(dir, "multi");
        const docker = join(dir, "docker");
        const tool = join(dir, "tool");
        writeFileSync(multi, "#!/bin/sh\n", { mode: 0o755 });
        writeFileSync(tool, `#!/bin/sh\nmkdir "${marker}"\n`, { mode: 0o755 });
        symlinkSync(multi, docker);
        const result = await run(
          { type: "process", command: tool, args: [], env_var: "SECRET" },
          { command_allowlist: [docker, tool], env_allowlist: [] },
        );
        expect(result.exit_code).toBe(0);
        expect(existsSync(marker)).toBe(true);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  // Skips on win32: creating a symlink needs Developer Mode or elevation there.
  it.skipIf(process.platform === "win32")(
    "runs a link whose entry has no dedicated name",
    async () => {
      const dir = realpathSync(mkdtempSync(join(tmpRoot, "entry-")));
      try {
        const marker = join(dir, "marker");
        const tool = join(dir, "tool");
        const alias = join(dir, "alias");
        writeFileSync(tool, `#!/bin/sh\nmkdir "${marker}"\n`, { mode: 0o755 });
        symlinkSync(tool, alias);
        const result = await run(
          { type: "process", command: alias, args: [], env_var: "SECRET" },
          { command_allowlist: [tool], env_allowlist: [] },
        );
        expect(result.exit_code).toBe(0);
        expect(existsSync(marker)).toBe(true);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    },
  );

  it("negative control: an ordinary allowlisted binary still runs", async () => {
    const result = await run(nodeAction(`process.stdout.write("ran")`));
    expect(result.exit_code).toBe(0);
    expect(result.stdout).toBe("ran");
  });

  it("negative control: the allowlist check still runs first", async () => {
    // git not in the allowlist -> COMMAND_NOT_ALLOWED, not the dedicated-context
    // refusal: the gate must not leak which binaries exist on the host.
    await expect(
      run(
        { type: "process", command: "git", args: [], env_var: "SECRET" },
        { command_allowlist: [NODE], env_allowlist: [] },
      ),
    ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
  });
});
