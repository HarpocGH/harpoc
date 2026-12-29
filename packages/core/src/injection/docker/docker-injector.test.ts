import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import type { MockInstance } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DockerRegistryAction, InjectionPolicy } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { OK_STEP } from "../__fixtures__/git-suite.js";
import { spawnCaptured } from "../spawn-captured.js";
import {
  buildDockerAuditDetails,
  DOCKER_HUB_AUTH_KEY,
  executeDockerRegistryAction,
  parseImageReference,
} from "./docker-injector.js";
import { copiesOf, expectAbsent, expectVaultError } from "@harpoc/test-utils";

vi.mock("../spawn-captured.js", () => ({ spawnCaptured: vi.fn() }));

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

const PULL_ACTION: DockerRegistryAction = {
  type: "docker_registry",
  operation: "pull",
  image: "registry.example.com/app:1.0",
  timeout_ms: 300_000,
};

// A fake `docker` binary on a temp PATH: it lets the command-allowlist
// resolution succeed on any host (docker need not be installed), while the
// mocked spawn seam guarantees it never actually runs.
let binDir: string;
let dockerPath: string;
let savedPath: string | undefined;

beforeEach(() => {
  vi.mocked(spawnCaptured).mockReset();
  vi.mocked(spawnCaptured).mockResolvedValue(OK_STEP);
  binDir = mkdtempSync(join(tmpdir(), "harpoc-docker-bin-"));
  const name = process.platform === "win32" ? "docker.exe" : "docker";
  dockerPath = join(binDir, name);
  writeFileSync(dockerPath, "", { mode: 0o755 });
  savedPath = process.env.PATH;
  process.env.PATH = binDir + delimiter + (savedPath ?? "");
});

afterEach(() => {
  if (savedPath === undefined) delete process.env.PATH;
  else process.env.PATH = savedPath;
  rmSync(binDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function allowed(overrides: Partial<InjectionPolicy> = {}): InjectionPolicy {
  return policy({
    host_allowlist: ["registry.example.com"],
    command_allowlist: [dockerPath],
    ...overrides,
  });
}

const SECRET = new Uint8Array(Buffer.from("robot:s3cr3t-registry-pass-value"));
const REGISTRY_PASSWORD = "s3cr3t-registry-pass-value";
const SHORT_USERNAME = "ab";

describe("executeDockerRegistryAction enforcement", () => {
  it("denies by default when the host allowlist is empty (fail-safe deny)", async () => {
    await expect(
      executeDockerRegistryAction(PULL_ACTION, SECRET, policy({ command_allowlist: [dockerPath] })),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
    expect(spawnCaptured).toHaveBeenCalledTimes(0);
  });

  it("denies a registry outside the allowlist", async () => {
    await expect(
      executeDockerRegistryAction(
        PULL_ACTION,
        SECRET,
        allowed({ host_allowlist: ["other-registry.example.com"] }),
      ),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
    expect(spawnCaptured).toHaveBeenCalledTimes(0);
  });

  it("requires the docker binary to be command-allowlisted (fail-safe deny)", async () => {
    await expect(
      executeDockerRegistryAction(
        PULL_ACTION,
        SECRET,
        policy({ host_allowlist: ["registry.example.com"] }),
      ),
    ).rejects.toMatchObject({ code: ErrorCode.COMMAND_NOT_ALLOWED });
    expect(spawnCaptured).toHaveBeenCalledTimes(0);
  });

  it("requires the default Docker Hub registry in the allowlist for a bare image (fail-safe)", async () => {
    // parseImageReference defaults a registry-less reference to
    // registry-1.docker.io — and that default host must still be present in
    // host_allowlist, so a bare image is not implicitly trusted.
    await expect(
      executeDockerRegistryAction(
        { ...PULL_ACTION, image: "library/nginx:latest" },
        SECRET,
        allowed(),
      ),
    ).rejects.toMatchObject({ code: ErrorCode.HOST_NOT_ALLOWED });
    expect(spawnCaptured).toHaveBeenCalledTimes(0);
  });

  it("admits a bare image once its default registry is allowlisted", async () => {
    await executeDockerRegistryAction(
      { ...PULL_ACTION, image: "library/nginx:latest" },
      SECRET,
      allowed({ host_allowlist: ["registry-1.docker.io"] }),
    );
    expect(spawnCaptured).toHaveBeenCalledOnce();
  });

  it("refuses an image reference starting with '-' before any spawn (argv option smuggling)", async () => {
    await expect(
      executeDockerRegistryAction({ ...PULL_ACTION, image: "-oEvil" }, SECRET, allowed()),
    ).rejects.toMatchObject({ code: ErrorCode.INVALID_INPUT });
    expect(spawnCaptured).toHaveBeenCalledTimes(0);
  });

  it("a refused use reads the value's text through a view: no Buffer.from took the value", async () => {
    const value = Uint8Array.from(SECRET);
    const from: MockInstance<typeof Buffer.from> = vi.spyOn(Buffer, "from");
    try {
      await expectVaultError(
        () => executeDockerRegistryAction({ ...PULL_ACTION, image: "-oEvil" }, value, allowed()),
        ErrorCode.INVALID_INPUT,
      );

      expect(copiesOf(from, value)).toHaveLength(0);
    } finally {
      from.mockRestore();
    }
  });
});

const NON_STRINGS: ReadonlyArray<readonly [string, unknown]> = [
  ["a number", 5],
  ["undefined", undefined],
  ["null", null],
  ["an array", ["-x"]],
  ["an object", {}],
];

describe("a non-string image of an unparsed caller is refused like a dash-led reference", () => {
  it.each(NON_STRINGS)(
    "an image that is %s: INVALID_INPUT with the leading-dash message, a row projection without registry or image, nothing spawned",
    async (_label, value) => {
      const action = { ...PULL_ACTION, image: value } as unknown as DockerRegistryAction;
      const err = await expectVaultError(
        () => executeDockerRegistryAction(action, SECRET, allowed()),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message === "docker image reference must not start with '-'").toBe(true);
      expect(buildDockerAuditDetails(action)).toStrictEqual({ operation: "pull" });
      expect(spawnCaptured).toHaveBeenCalledTimes(0);
    },
  );
});

describe("executeDockerRegistryAction result mapping", () => {
  it("returns a process-shaped success envelope on exit 0", async () => {
    vi.mocked(spawnCaptured).mockResolvedValue({
      ...OK_STEP,
      stdout: "Pulled\n",
    });

    const result = await executeDockerRegistryAction(PULL_ACTION, SECRET, allowed());

    expect(result.result).toEqual({
      type: "docker_registry",
      operation: "pull",
      exit_code: 0,
      stdout: "Pulled\n",
      stderr: "",
      timed_out: undefined,
      truncated: undefined,
      signal: undefined,
      error: undefined,
    });
    expect(result.sanitized).toBe(false);
  });

  it("reports sanitized when the spawn seam's redaction changed the captured output", async () => {
    vi.mocked(spawnCaptured).mockResolvedValue({ ...OK_STEP, redacted: true });

    const result = await executeDockerRegistryAction(PULL_ACTION, SECRET, allowed());

    expect(result.sanitized).toBe(true);
    // The flag rides the execution envelope only — the wire result is untouched.
    expect(result.result).not.toHaveProperty("sanitized");
  });

  it("maps a non-zero docker exit to DOCKER_OPERATION_FAILED", async () => {
    vi.mocked(spawnCaptured).mockResolvedValue({
      ...OK_STEP,
      exit_code: 1,
      stderr: "manifest unknown",
    });

    await expect(executeDockerRegistryAction(PULL_ACTION, SECRET, allowed())).rejects.toMatchObject(
      { code: ErrorCode.DOCKER_OPERATION_FAILED },
    );
  });

  it("maps a spawn failure to DOCKER_OPERATION_FAILED", async () => {
    vi.mocked(spawnCaptured).mockResolvedValue({
      ...OK_STEP,
      exit_code: null,
      spawn_failed: true,
    });

    await expect(executeDockerRegistryAction(PULL_ACTION, SECRET, allowed())).rejects.toMatchObject(
      { code: ErrorCode.DOCKER_OPERATION_FAILED },
    );
  });

  it.each([
    ["a client that did not start", { spawn_failed: true }],
    ["a client that a signal ended", { signal: "SIGKILL" as const }],
  ])("names the exit code of %s unknown", async (_title, outcome) => {
    vi.mocked(spawnCaptured).mockResolvedValue({ ...OK_STEP, exit_code: null, ...outcome });

    const err = await expectVaultError(
      () => executeDockerRegistryAction(PULL_ACTION, SECRET, allowed()),
      ErrorCode.DOCKER_OPERATION_FAILED,
    );
    expect(err.message).toBe("Docker operation failed (exit code unknown)");
  });

  it("returns a graceful PROCESS_TIMEOUT result (not a throw) on timeout", async () => {
    vi.mocked(spawnCaptured).mockResolvedValue({
      ...OK_STEP,
      exit_code: null,
      timed_out: true,
      signal: "SIGKILL",
    });

    const result = await executeDockerRegistryAction(PULL_ACTION, SECRET, allowed());

    expect(result.result).toMatchObject({
      type: "docker_registry",
      operation: "pull",
      timed_out: true,
      error: ErrorCode.PROCESS_TIMEOUT,
    });
  });

  it("redacts a username at the shared floor (MIN_REDACTABLE_FRAGMENT)", async () => {
    await executeDockerRegistryAction(
      PULL_ACTION,
      new Uint8Array(Buffer.from("abc:s3cr3t-registry-pass-value")),
      allowed(),
    );

    const opts = vi.mocked(spawnCaptured).mock.calls[0]?.[2];
    expect(opts?.redact).toContain("s3cr3t-registry-pass-value");
    expect(opts?.redact).toContain("abc");
  });

  it("leaves a 1-2 char username out of the redaction set (would shred output)", async () => {
    await executeDockerRegistryAction(
      PULL_ACTION,
      new Uint8Array(Buffer.from("ab:s3cr3t-registry-pass-value")),
      allowed(),
    );

    const opts = vi.mocked(spawnCaptured).mock.calls[0]?.[2];
    expectAbsent(opts?.redact, SHORT_USERNAME);
    expect(opts?.redact).toContain(REGISTRY_PASSWORD);
  });
});

describe("parseImageReference", () => {
  it("extracts a registry host from a fully qualified reference", () => {
    expect(parseImageReference("registry.example.com/team/app:1.0")).toEqual({
      registry: "registry.example.com",
      repository: "team/app:1.0",
      credentialKey: "registry.example.com",
    });
  });

  it("keeps a host:port registry authority intact", () => {
    expect(parseImageReference("localhost:5000/app:dev")).toEqual({
      registry: "localhost:5000",
      repository: "app:dev",
      credentialKey: "localhost:5000",
    });
  });

  it("defaults a registry-less reference to registry-1.docker.io", () => {
    expect(parseImageReference("nginx:latest")).toEqual({
      registry: "registry-1.docker.io",
      repository: "nginx:latest",
      credentialKey: DOCKER_HUB_AUTH_KEY,
    });
  });

  it("treats a user/repo first segment (no dot/colon) as Docker Hub, not a registry", () => {
    expect(parseImageReference("myuser/myapp:1.0")).toEqual({
      registry: "registry-1.docker.io",
      repository: "myuser/myapp:1.0",
      credentialKey: DOCKER_HUB_AUTH_KEY,
    });
  });

  it("treats docker.io/… and index.docker.io/… as Docker Hub, with the repository behind the domain", () => {
    expect(parseImageReference("docker.io/library/nginx:latest")).toEqual({
      registry: "registry-1.docker.io",
      repository: "library/nginx:latest",
      credentialKey: DOCKER_HUB_AUTH_KEY,
    });
    expect(parseImageReference("index.docker.io/user/app")).toEqual({
      registry: "registry-1.docker.io",
      repository: "user/app",
      credentialKey: DOCKER_HUB_AUTH_KEY,
    });
  });

  it("treats a first segment carrying an uppercase letter as a registry host, as docker does", () => {
    expect(parseImageReference("MyHost/app")).toEqual({
      registry: "MyHost",
      repository: "app",
      credentialKey: "MyHost",
    });
    expect(parseImageReference("Docker.io/app")).toEqual({
      registry: "Docker.io",
      repository: "app",
      credentialKey: "Docker.io",
    });
  });

  it("recognizes localhost as a registry host", () => {
    expect(parseImageReference("localhost/app")).toEqual({
      registry: "localhost",
      repository: "app",
      credentialKey: "localhost",
    });
  });
});

describe("buildDockerAuditDetails", () => {
  it("names registry (parsed), image and operation", () => {
    expect(buildDockerAuditDetails(PULL_ACTION)).toEqual({
      registry: "registry.example.com",
      image: "registry.example.com/app:1.0",
      operation: "pull",
    });
  });

  it("reports the default registry for a bare image", () => {
    expect(
      buildDockerAuditDetails({ ...PULL_ACTION, operation: "push", image: "nginx:latest" }),
    ).toEqual({
      registry: "registry-1.docker.io",
      image: "nginx:latest",
      operation: "push",
    });
  });
});
