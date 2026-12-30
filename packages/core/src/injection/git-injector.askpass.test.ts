import { spawnSync } from "node:child_process";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicy } from "@harpoc/shared";
import { resolveSupportedGit } from "./__fixtures__/supported-git.js";
import { OK_STEP } from "./__fixtures__/git-suite.js";
import { GitInjector } from "./git-injector.js";
import { spawnCaptured } from "./spawn-captured.js";
import { system32Path } from "../win32-paths.js";

vi.mock("./git-injector-version.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./git-injector-version.js")>();
  return {
    ...actual,
    readGitVersion: vi.fn<typeof actual.readGitVersion>(async () => ({
      major: 2,
      minor: 37,
      patch: 0,
    })),
  };
});
vi.mock("./spawn-captured.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./spawn-captured.js")>();
  return { ...actual, spawnCaptured: vi.fn() };
});
// allowed.example resolves nowhere; the partial mock lets it past the DNS step of
// validateUrl so the repository URL can carry the ports these cases turn on.
vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return {
    ...actual,
    validateUrl: vi.fn(async (urlStr: string) => {
      const url = new URL(urlStr);
      if (url.hostname === "allowed.example") {
        return { url, resolvedAddresses: ["203.0.113.10"] };
      }
      return actual.validateUrl(urlStr);
    }),
  };
});

const GIT = resolveSupportedGit();

const REFUSAL = "harpoc: refusing to supply the credential for an unexpected host\n";
const GIT_USERNAME = "git-user";
const GIT_TOKEN = "s3cret-token-value";

function policy(url: string): InjectionPolicy {
  return {
    url_allowlist: [url],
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

interface AskpassRun {
  stdout: string;
  stderr: string;
  status: number;
}

const LAUNCHER_DEADLINE_MS = 30_000;

/** Run the written launcher as git does: one argument, the prompt. */
function runLauncher(env: Record<string, string>, prompt: string): AskpassRun {
  const launcher = env.GIT_ASKPASS as string;
  const r =
    process.platform === "win32"
      ? spawnSync(system32Path("cmd.exe"), ["/d", "/s", "/c", `""${launcher}" "${prompt}""`], {
          env,
          encoding: "utf8",
          windowsVerbatimArguments: true,
          timeout: LAUNCHER_DEADLINE_MS,
          killSignal: "SIGKILL",
        })
      : spawnSync(launcher, [prompt], {
          env,
          encoding: "utf8",
          timeout: LAUNCHER_DEADLINE_MS,
          killSignal: "SIGKILL",
        });
  if (r.error !== undefined) throw r.error;
  return { stdout: r.stdout ?? "", stderr: r.stderr ?? "", status: r.status ?? -1 };
}

// The askpass helper binds the credential to the validated origin — scheme,
// host and port — not the hostname alone: another port or scheme on the validated
// host is another service.
describe.skipIf(GIT === null)("GitInjector askpass binds the validated origin", () => {
  const injector = new GitInjector(null);
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
  });

  afterEach(() => {
    spawnMock.mockReset();
  });

  /** Clone `repository` and run every prompt through the launcher of its first credential-bearing step. */
  async function promptsFor(
    repository: string,
    allow: string,
    prompts: string[],
  ): Promise<{ origin: string | undefined; runs: AskpassRun[] }> {
    let origin: string | undefined;
    let runs: AskpassRun[] | undefined;
    spawnMock.mockImplementation((_cmd, _args, opts) => {
      const env = (opts as { env: Record<string, string> }).env;
      if (env.GIT_ASKPASS && runs === undefined) {
        origin = env.HARPOC_GIT_ORIGIN;
        runs = prompts.map((p) => runLauncher(env, p));
      }
      return Promise.resolve(OK_STEP);
    });
    await injector.executeWithSecret(
      { type: "git", operation: "clone", repository },
      new Uint8Array(Buffer.from(`${GIT_USERNAME}:${GIT_TOKEN}`)),
      policy(allow),
      undefined,
    );
    expect(runs).toBeDefined();
    return { origin, runs: runs as AskpassRun[] };
  }

  it("refuses both prompts for another port on the validated host", async () => {
    const { origin, runs } = await promptsFor(
      "https://allowed.example:8443/org/r.git",
      "https://allowed.example:8443/*",
      [
        "Username for 'https://allowed.example:9443': ",
        "Password for 'https://u@allowed.example:9443': ",
      ],
    );
    expect(runs).toEqual([
      { stdout: "", stderr: REFUSAL, status: 1 },
      { stdout: "", stderr: REFUSAL, status: 1 },
    ]);
    expect(origin).toBe("https://allowed.example:8443");
  });

  it("answers both prompts for the validated port", async () => {
    const { runs } = await promptsFor(
      "https://allowed.example:8443/org/r.git",
      "https://allowed.example:8443/*",
      [
        "Username for 'https://allowed.example:8443': ",
        `Password for 'https://${GIT_USERNAME}@allowed.example:8443': `,
      ],
    );
    expect(runs.map((r) => [r.stdout.trim(), r.status])).toEqual([
      [GIT_USERNAME, 0],
      [GIT_TOKEN, 0],
    ]);
  });

  it("treats the scheme's default port as the same port, written or omitted", async () => {
    const { origin, runs } = await promptsFor(
      "https://allowed.example/org/r.git",
      "https://allowed.example/*",
      [
        "Username for 'https://allowed.example': ",
        "Username for 'https://allowed.example:443': ",
        `Password for 'https://${GIT_USERNAME}@ALLOWED.example:443': `,
        "Username for 'https://allowed.example:8443': ",
      ],
    );
    expect(origin).toBe("https://allowed.example");
    expect(runs.map((r) => [r.stdout.trim(), r.status])).toEqual([
      [GIT_USERNAME, 0],
      [GIT_USERNAME, 0],
      [GIT_TOKEN, 0],
      ["", 1],
    ]);
  });

  it("refuses a prompt on another scheme for the validated host", async () => {
    const { runs } = await promptsFor(
      "https://allowed.example/org/r.git",
      "https://allowed.example/*",
      [
        "Username for 'http://allowed.example': ",
        `Password for 'http://${GIT_USERNAME}@allowed.example': `,
        `Password for 'http://${GIT_USERNAME}@allowed.example:443': `,
      ],
    );
    expect(runs).toEqual([
      { stdout: "", stderr: REFUSAL, status: 1 },
      { stdout: "", stderr: REFUSAL, status: 1 },
      { stdout: "", stderr: REFUSAL, status: 1 },
    ]);
  });

  it("carries the repository's explicit default port as the bare origin", async () => {
    const { origin, runs } = await promptsFor(
      "https://allowed.example:443/org/r.git",
      "https://allowed.example/*",
      ["Username for 'https://allowed.example': "],
    );
    expect(origin).toBe("https://allowed.example");
    expect(runs[0]?.stdout.trim()).toBe(GIT_USERNAME);
  });
});
