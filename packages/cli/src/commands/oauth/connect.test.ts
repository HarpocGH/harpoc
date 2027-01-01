import { PassThrough } from "node:stream";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// ── Hoisted mocks (available inside vi.mock factories) ─────────────

const { mockEngine, mockManager, managerCtorCalls } = vi.hoisted(() => ({
  mockEngine: {
    destroy: vi.fn().mockResolvedValue(undefined),
  },
  mockManager: {
    startAuthorizationCode: vi.fn(),
    startClientCredentials: vi.fn(),
    startDeviceCode: vi.fn(),
    cancelFlow: vi.fn(),
    cancelPendingFlows: vi.fn(),
  },
  managerCtorCalls: [] as { engine: unknown; options: Record<string, unknown> }[],
}));

// ── Module mocks ───────────────────────────────────────────────────

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

vi.mock("../../utils/prompt.js", () => ({
  promptHidden: vi.fn().mockResolvedValue(""),
}));

vi.mock("@harpoc/oauth-proxy", async (importOriginal) => {
  const original = await importOriginal<typeof import("@harpoc/oauth-proxy")>();
  return {
    ...original,
    OAuthManager: vi.fn().mockImplementation(function (engine: unknown, options: unknown) {
      managerCtorCalls.push({ engine, options: options as Record<string, unknown> });
      return mockManager;
    }),
    defaultOpenBrowser: vi.fn().mockResolvedValue(undefined),
  };
});

// ── Helpers ────────────────────────────────────────────────────────

import { VaultError } from "@harpoc/shared";
import { promptHidden } from "../../utils/prompt.js";
import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { defaultOpenBrowser } from "@harpoc/oauth-proxy";
import { registerOAuthConnectCommand } from "./connect.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

const run = buildCli(
  (program) => registerOAuthConnectCommand(program.command("oauth").description("OAuth")),
  ["oauth", "connect"],
);

const AUTH_RESULT = {
  handle: "secret://gh-token",
  status: "authorized" as const,
  message: "OAuth flow completed successfully for github",
};

// ── Tests ──────────────────────────────────────────────────────────

describe("oauth connect", () => {
  let spies: CliSpies;
  const savedEnv = process.env.HARPOC_OAUTH_CLIENT_SECRET;

  beforeEach(() => {
    vi.clearAllMocks();
    managerCtorCalls.length = 0;
    delete process.env.HARPOC_OAUTH_CLIENT_SECRET;
    vi.mocked(promptHidden).mockResolvedValue("");
    mockManager.startAuthorizationCode.mockResolvedValue(AUTH_RESULT);
    mockManager.startClientCredentials.mockResolvedValue({
      ...AUTH_RESULT,
      message: "Client credentials flow completed for github",
    });
    spies = spyCli();
  });

  afterEach(() => {
    if (savedEnv === undefined) {
      delete process.env.HARPOC_OAUTH_CLIENT_SECRET;
    } else {
      process.env.HARPOC_OAUTH_CLIENT_SECRET = savedEnv;
    }
    spies.restore();
  });

  it("runs authorization_code by default with preset-merged endpoints", async () => {
    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    expect(mockManager.startAuthorizationCode).toHaveBeenCalledTimes(1);
    const [name, config, project] = mockManager.startAuthorizationCode.mock.calls[0] as [
      string,
      { token_endpoint: string; client_secret?: string },
      string | undefined,
    ];
    expect(name).toBe("gh-token");
    expect(config.token_endpoint).toBe("https://github.com/login/oauth/access_token");
    expect(config.client_secret).toBeUndefined();
    expect(project).toBeUndefined();
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("OK: OAuth secret connected"),
    );
    expect(mockEngine.destroy).toHaveBeenCalled();
  });

  it("an empty prompt means a public client (no client_secret)", async () => {
    vi.mocked(promptHidden).mockResolvedValue("");

    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    expect(promptHidden).toHaveBeenCalledTimes(1);
    const config = mockManager.startAuthorizationCode.mock.calls[0]?.[1] as {
      client_secret?: string;
    };
    expect(config.client_secret).toBeUndefined();
  });

  it("uses the prompted client secret", async () => {
    vi.mocked(promptHidden).mockResolvedValue("prompted-secret");

    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    const config = mockManager.startAuthorizationCode.mock.calls[0]?.[1] as {
      client_secret?: string;
    };
    expect(config.client_secret).toBe("prompted-secret");
  });

  it("HARPOC_OAUTH_CLIENT_SECRET wins and the prompt is never shown", async () => {
    process.env.HARPOC_OAUTH_CLIENT_SECRET = "env-secret";

    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    expect(promptHidden).toHaveBeenCalledTimes(0);
    const config = mockManager.startAuthorizationCode.mock.calls[0]?.[1] as {
      client_secret?: string;
    };
    expect(config.client_secret).toBe("env-secret");
  });

  // The flag reaches the manager's config; the manager's use of it (the
  // authorization URL, the code exchange) is pinned in oauth-proxy's tests.
  it("--redirect-uri reaches the manager's config as redirect_uri", async () => {
    await run([
      "gh-token",
      "--provider",
      "github",
      "--client-id",
      "client-1",
      "--redirect-uri",
      "http://127.0.0.1:8765/callback",
    ]);

    expect(mockManager.startAuthorizationCode).toHaveBeenCalledTimes(1);
    const config = mockManager.startAuthorizationCode.mock.calls[0]?.[1] as {
      redirect_uri?: string;
    };
    expect(config.redirect_uri).toBe("http://127.0.0.1:8765/callback");
  });

  it.each([
    { flow: [], start: "startAuthorizationCode" },
    { flow: ["--client-credentials"], start: "startClientCredentials" },
    { flow: ["--device"], start: "startDeviceCode" },
  ] as const)(
    "--pq-key-exchange reaches the configuration of $start, absent without it",
    async ({ flow, start }) => {
      process.env.HARPOC_OAUTH_CLIENT_SECRET = "cc-secret";
      mockManager.startDeviceCode.mockResolvedValue({
        handle: "secret://gh-token",
        auth_url: "https://github.com/login/device",
        user_code: "ABCD-1234",
        completion: Promise.resolve(),
      });
      const line = ["gh-token", "--provider", "github", "--client-id", "client-1", ...flow];

      await run([...line, "--pq-key-exchange"]);
      await run(line);

      const configs = mockManager[start].mock.calls.map(
        (call) => call[1] as { pq_key_exchange?: boolean },
      );
      expect(configs.map((config) => config.pq_key_exchange)).toEqual([true, undefined]);
    },
  );

  it("--client-credentials runs the client-credentials flow", async () => {
    process.env.HARPOC_OAUTH_CLIENT_SECRET = "cc-secret";

    await run([
      "cc-token",
      "--provider",
      "github",
      "--client-id",
      "client-1",
      "--client-credentials",
    ]);

    expect(mockManager.startClientCredentials).toHaveBeenCalledTimes(1);
    expect(mockManager.startAuthorizationCode).toHaveBeenCalledTimes(0);
  });

  it("client_credentials without a client secret exits with guidance after the vault loads, the engine released (negative control)", async () => {
    vi.mocked(promptHidden).mockResolvedValue("");

    await expect(
      run(["cc-token", "--provider", "github", "--client-id", "client-1", "--client-credentials"]),
    ).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("client_credentials requires a client secret"),
    );
    expect(mockManager.startClientCredentials).toHaveBeenCalledTimes(0);
    expect(vi.mocked(loadUnlockedEngine)).toHaveBeenCalledTimes(1);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("loads the vault before prompting for the client secret", async () => {
    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    const [loaded] = vi.mocked(loadUnlockedEngine).mock.invocationCallOrder;
    const [prompted] = vi.mocked(promptHidden).mock.invocationCallOrder;
    expect(loaded).toBeDefined();
    expect(prompted).toBeDefined();
    expect(loaded as number).toBeLessThan(prompted as number);
    expect(mockManager.startAuthorizationCode).toHaveBeenCalledTimes(1);
  });

  it.each<{ flag: string; args: string[]; message: string }>([
    {
      flag: "--provider",
      args: ["gh-token", "--client-id", "client-1"],
      message: "--provider is required (github | google | microsoft | slack | custom).",
    },
    {
      flag: "--client-id",
      args: ["gh-token", "--provider", "github"],
      message: "--client-id is required.",
    },
  ])(
    "a missing $flag is refused INVALID_INPUT before the vault loads and before the prompt",
    async ({ args, message }) => {
      await expect(run([...args, "--json"])).rejects.toThrow("process.exit");

      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message,
      });
      expect(promptHidden).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );

  it.each<{ refusal: string; args: string[]; message: string }>([
    {
      refusal: "a plain-http non-loopback --token-endpoint",
      args: [
        "c-token",
        "--provider",
        "custom",
        "--client-id",
        "client-1",
        "--client-credentials",
        "--token-endpoint",
        "http://192.0.2.10/token",
      ],
      message: "token_endpoint: URL must use HTTPS (plain HTTP is allowed for loopback only)",
    },
    {
      refusal: "a custom provider without --token-endpoint",
      args: ["c-token", "--provider", "custom", "--client-id", "client-1", "--client-credentials"],
      message: 'token_endpoint is required for provider "custom"',
    },
    {
      refusal: "an unknown --auth-method",
      args: [
        "gh-token",
        "--provider",
        "github",
        "--client-id",
        "client-1",
        "--auth-method",
        "none",
      ],
      message: "token_endpoint_auth_method: must be one of client_secret_post, client_secret_basic",
    },
  ])(
    "$refusal is refused SCHEMA_VALIDATION_ERROR before the vault loads and before the prompt",
    async ({ args, message }) => {
      vi.mocked(promptHidden).mockResolvedValue("S3CRET-TOKEN-xyz");

      await expect(run([...args, "--json"])).rejects.toThrow("process.exit");

      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "SCHEMA_VALIDATION_ERROR",
        message,
      });
      expect(promptHidden).toHaveBeenCalledTimes(0);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    },
  );

  it("a cancelled client-secret prompt prints the prompt's words as INVALID_INPUT and releases the loaded engine", async () => {
    const actual =
      await vi.importActual<typeof import("../../utils/prompt.js")>("../../utils/prompt.js");
    vi.mocked(promptHidden).mockImplementationOnce((message) => {
      const input = new PassThrough();
      const cancelled = actual.promptHidden(message, input, new PassThrough());
      input.write("\x03");
      return cancelled;
    });

    await expect(
      run(["gh-token", "--provider", "github", "--client-id", "client-1"]),
    ).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy.mock.calls).toEqual([["Error: [INVALID_INPUT] User cancelled"]]);
    expect(vi.mocked(loadUnlockedEngine)).toHaveBeenCalledTimes(1);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(managerCtorCalls).toHaveLength(0);
  });

  it("--device and --client-credentials are mutually exclusive", async () => {
    await expect(
      run([
        "x-token",
        "--provider",
        "github",
        "--client-id",
        "c",
        "--device",
        "--client-credentials",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("mutually exclusive"));
  });

  it("--device with --client-credentials under --json is refused as an INVALID_INPUT envelope", async () => {
    await expect(
      run([
        "x-token",
        "--provider",
        "github",
        "--client-id",
        "c",
        "--device",
        "--client-credentials",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: "--device and --client-credentials are mutually exclusive.",
    });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("client_credentials without a client secret under --json is refused as an INVALID_INPUT envelope", async () => {
    vi.mocked(promptHidden).mockResolvedValue("");

    await expect(
      run([
        "cc-token",
        "--provider",
        "github",
        "--client-id",
        "client-1",
        "--client-credentials",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message:
        "client_credentials requires a client secret. Set HARPOC_OAUTH_CLIENT_SECRET or enter it at the prompt.",
    });
  });

  it("--device prints the user code and resolves only after completion settles", async () => {
    let releaseCompletion: () => void = () => {};
    const completion = new Promise<void>((resolve) => {
      releaseCompletion = resolve;
    });
    mockManager.startDeviceCode.mockResolvedValue({
      handle: "secret://dev-token",
      status: "pending_authorization",
      auth_url: "https://github.com/login/device",
      user_code: "ABCD-1234",
      message: "visit and enter code",
      completion,
    });

    let finished = false;
    const runPromise = run([
      "dev-token",
      "--provider",
      "github",
      "--client-id",
      "client-1",
      "--device",
    ]).then(() => {
      finished = true;
    });

    await vi.waitFor(() => {
      expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("ABCD-1234"));
    });
    expect(finished).toBe(false);

    releaseCompletion();
    await runPromise;
    expect(finished).toBe(true);
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("OK: OAuth secret connected"),
    );
  });

  it("the default openBrowser prints the URL and does not launch a browser", async () => {
    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    const options = managerCtorCalls[0]?.options as {
      openBrowser: (url: string) => Promise<void>;
    };
    await options.openBrowser("https://github.com/login/oauth/authorize?x=1");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("https://github.com/login/oauth/authorize?x=1"),
    );
    expect(defaultOpenBrowser).toHaveBeenCalledTimes(0);
  });

  it("--open additionally launches the browser", async () => {
    await run(["gh-token", "--provider", "github", "--client-id", "client-1", "--open"]);

    const options = managerCtorCalls[0]?.options as {
      openBrowser: (url: string) => Promise<void>;
    };
    await options.openBrowser("https://example.com/auth");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("https://example.com/auth"),
    );
    expect(defaultOpenBrowser).toHaveBeenCalledWith("https://example.com/auth");
  });

  it("forwards --callback-port and --timeout into OAuthManager options", async () => {
    await run([
      "gh-token",
      "--provider",
      "github",
      "--client-id",
      "client-1",
      "--callback-port",
      "0",
      "--timeout",
      "5",
    ]);

    expect(managerCtorCalls[0]?.options).toMatchObject({
      callbackPort: 0,
      callbackTimeoutMs: 5000,
      deviceTimeoutMs: 5000,
    });
  });

  it("--timeout hands the manager 1000 to 86400000 ms for a device flow, and a value beyond its bounds is refused before the vault loads", async () => {
    const line = ["gh-token", "--provider", "github", "--client-id", "client-1", "--timeout"];

    await run([...line, "1"]);
    await run([...line, "86400"]);
    vi.mocked(loadUnlockedEngine).mockClear();
    await expect(run([...line, "0"])).rejects.toThrow("process.exit");
    await expect(run([...line, "86401"])).rejects.toThrow("process.exit");

    expect(managerCtorCalls.map(({ options }) => options.deviceTimeoutMs)).toEqual([
      1000, 86_400_000,
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it.each([
    {
      what: "a wait that timed out, by the bound or by the provider's word, is told with its length",
      thrown: () => VaultError.oauthCallbackTimeout(),
      line: "Error: [OAUTH_CALLBACK_TIMEOUT] Device authorization timed out after 42s - the secret remains pending; re-run 'oauth connect' to retry",
    },
    {
      what: "any other end of a device flow is told as the manager ends it",
      thrown: () => VaultError.oauthFlowFailed("User denied authorization"),
      line: "Error: [OAUTH_FLOW_FAILED] OAuth flow failed: User denied authorization",
    },
  ])("--device: $what, the engine released", async ({ thrown, line }) => {
    vi.useFakeTimers({ toFake: ["performance"] });
    try {
      let end: (err: unknown) => void = () => {};
      mockManager.startDeviceCode.mockResolvedValue({
        handle: "secret://dev-token",
        status: "pending_authorization",
        auth_url: "https://github.com/login/device",
        user_code: "ABCD-1234",
        message: "visit and enter code",
        completion: new Promise<void>((_, reject) => {
          end = reject;
        }),
      });
      const ended = expect(
        run(["dev-token", "--provider", "github", "--client-id", "client-1", "--device"]),
      ).rejects.toThrow("process.exit");
      await vi.waitFor(() => expect(spies.stderr()).toContain("Waiting for authorization..."));

      vi.advanceTimersByTime(42_000);
      end(thrown());

      await ended;
      expect(spies.exitSpy).toHaveBeenCalledWith(1);
      expect(spies.errorSpy.mock.calls.at(-1)).toEqual([line]);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects an invalid --callback-port", async () => {
    await expect(
      run(["gh-token", "--provider", "github", "--client-id", "c", "--callback-port", "70000"]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid callback port"));
  });

  it("SIGINT cancels pending flows and destroys the engine", async () => {
    const onceSpy = vi.spyOn(process, "once");
    spies.exitSpy.mockImplementation(() => undefined as never);

    await run(["gh-token", "--provider", "github", "--client-id", "client-1"]);

    const sigintCall = onceSpy.mock.calls.find((call) => call[0] === "SIGINT");
    expect(sigintCall).toBeDefined();
    (sigintCall?.[1] as () => void)();

    expect(mockManager.cancelPendingFlows).toHaveBeenCalled();
    await vi.waitFor(() => {
      expect(spies.exitSpy).toHaveBeenCalledWith(130);
    });
    expect(mockEngine.destroy).toHaveBeenCalled();
    onceSpy.mockRestore();
  });

  it("--json prints a single JSON document to stdout", async () => {
    await run(["gh-token", "--provider", "github", "--client-id", "client-1", "--json"]);

    expect(spies.logSpy).toHaveBeenCalledTimes(1);
    const printed = JSON.parse(spies.logSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(printed).toEqual({
      handle: "secret://gh-token",
      status: "authorized",
      message: "OAuth flow completed successfully for github",
    });
  });
});
