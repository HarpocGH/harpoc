import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InjectionPolicy } from "@harpoc/shared";
import { VaultError } from "@harpoc/shared";

const { mockEngine } = vi.hoisted(() => ({
  mockEngine: {
    getInjectionPolicy: vi.fn<() => Promise<InjectionPolicy>>(),
    setInjectionPolicy: vi.fn().mockResolvedValue(undefined),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

import { registerSecretAllowCommand } from "./allow.js";
import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

const run = buildCli(
  (program) => registerSecretAllowCommand(program.command("secret")),
  ["secret", "allow"],
);

const STORED: InjectionPolicy = {
  url_allowlist: ["https://api.telegram.org/botharpoc:bot-token/*"],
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
  proxy: true,
  ssh_agent_socket: false,
  local_dirs: [],
  ssh_bootstrap: null,
  render: { entries: [], approvals: [] },
  kept_response_headers: ["x-old-*"],
  proxy_path_prefix: "bot",
  pq_key_exchange: false,
};

const KEPT_TEXT =
  "Invalid kept response header: a header name, or a name's beginning followed by one *";
const NEVER_KEPT_TEXT = "kept_response_headers names a header that is never kept";

let spies: CliSpies;

beforeEach(() => {
  vi.clearAllMocks();
  spies = spyCli();
  mockEngine.getInjectionPolicy.mockResolvedValue(structuredClone(STORED));
});

afterEach(() => {
  spies.restore();
});

const written = (): Array<[string[], string | null]> =>
  mockEngine.setInjectionPolicy.mock.calls.map((call) => {
    const policy = call[1] as InjectionPolicy;
    return [policy.kept_response_headers, policy.proxy_path_prefix];
  });

describe("secret allow — --keep-response-header and --proxy-path", () => {
  it("the kept-header group replaces the stored list in lower case, --no-keep-response-header empties it, neither keeps it", async () => {
    await run([
      "secret://k",
      "--keep-response-header",
      "X-RateLimit-Remaining",
      "--keep-response-header",
      "x-request-*",
    ]);
    await run(["secret://k", "--no-keep-response-header"]);
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(written()).toEqual([
      [["x-ratelimit-remaining", "x-request-*"], "bot"],
      [[], "bot"],
      [["x-old-*"], "bot"],
    ]);
  });

  it('--proxy-path alone sets "", --proxy-path <prefix> sets the prefix, --no-proxy-path sets null, neither keeps it', async () => {
    await run(["secret://k", "--proxy-path"]);
    await run(["secret://k", "--proxy-path", "tg"]);
    await run(["secret://k", "--no-proxy-path"]);
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(written()).toEqual([
      [["x-old-*"], ""],
      [["x-old-*"], "tg"],
      [["x-old-*"], null],
      [["x-old-*"], "bot"],
    ]);
  });

  it("the proxy-path pair given twice: the last spelling wins, as the command's other --no- pairs", async () => {
    await run(["secret://k", "--proxy-path", "tg", "--no-proxy-path"]);
    await run(["secret://k", "--no-proxy-path", "--proxy-path", "tg"]);
    await run(["secret://k", "--no-proxy-path", "--proxy-path"]);
    expect(written()).toEqual([
      [["x-old-*"], null],
      [["x-old-*"], "tg"],
      [["x-old-*"], ""],
    ]);
  });

  it("--clear resets both, and a flag beside it sets its own field", async () => {
    await run(["secret://k", "--clear"]);
    await run(["secret://k", "--clear", "--keep-response-header", "x-a", "--proxy-path", "tg"]);
    expect(written()).toEqual([
      [[], null],
      [["x-a"], "tg"],
    ]);
  });

  it("--show beside the flags is a show: both fields printed as stored, nothing set", async () => {
    await run(["secret://k", "--show", "--keep-response-header", "x-a", "--no-proxy-path"]);
    expect(spies.stdout()).toBe(JSON.stringify(STORED, null, 2));
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it.each<[string, string[], string]>([
    [
      "--no-keep-response-header after --keep-response-header",
      ["--keep-response-header", "x-a", "--no-keep-response-header"],
      "Error: [INVALID_INPUT] --no-keep-response-header conflicts with --keep-response-header",
    ],
    [
      "--keep-response-header after --no-keep-response-header",
      ["--no-keep-response-header", "--keep-response-header", "x-a"],
      "Error: [INVALID_INPUT] --no-keep-response-header conflicts with --keep-response-header",
    ],
    [
      "an entry with a space",
      ["--keep-response-header", "x a"],
      `Error: [SCHEMA_VALIDATION_ERROR] --keep-response-header: ${KEPT_TEXT}`,
    ],
    [
      "a bare *",
      ["--keep-response-header", "*"],
      `Error: [SCHEMA_VALIDATION_ERROR] --keep-response-header: ${KEPT_TEXT}`,
    ],
    [
      "two refused entries beside a good one, the rule named once",
      [
        "--keep-response-header",
        "x a",
        "--keep-response-header",
        "ok",
        "--keep-response-header",
        "y:b",
      ],
      `Error: [SCHEMA_VALIDATION_ERROR] --keep-response-header: ${KEPT_TEXT}`,
    ],
    [
      "33 entries",
      Array.from({ length: 33 }, (_, i) => ["--keep-response-header", `x-${i}`]).flat(),
      "Error: [SCHEMA_VALIDATION_ERROR] --keep-response-header: Too big: expected array to have <=32 items",
    ],
    [
      "--no-keep-response-header taken as the entry",
      ["--keep-response-header", "--no-keep-response-header"],
      "Error: [INVALID_INPUT] --keep-response-header: a flag, not an entry",
    ],
    [
      "--no-proxy-path taken as the entry",
      ["--keep-response-header", "--no-proxy-path"],
      "Error: [INVALID_INPUT] --keep-response-header: a flag, not an entry",
    ],
    [
      "--show taken as the entry",
      ["--keep-response-header", "--show"],
      "Error: [INVALID_INPUT] --keep-response-header: a flag, not an entry",
    ],
    [
      "a prefix with a slash",
      ["--proxy-path", "bot/"],
      "Error: [SCHEMA_VALIDATION_ERROR] --proxy-path: Invalid proxy path prefix characters",
    ],
    [
      "a prefix of 33 characters",
      ["--proxy-path", "b".repeat(33)],
      "Error: [SCHEMA_VALIDATION_ERROR] --proxy-path: Too big: expected string to have <=32 characters",
    ],
  ])(
    "refused before the vault opens, naming the flag and the rule: %s",
    async (_case, args, line) => {
      await expect(run(["secret://k", ...args])).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([[line]]);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
    },
  );

  it.each<[string, string[], string[]]>([
    ["Set-Cookie", ["--keep-response-header", "Set-Cookie"], ["set-cookie"]],
    [
      "a * entry that names only proxy-* headers, beside a good one",
      ["--keep-response-header", "x-a", "--keep-response-header", "Proxy-*"],
      ["x-a", "proxy-*"],
    ],
    ["__proto__", ["--keep-response-header", "__proto__"], ["__proto__"]],
  ])(
    "an entry that can name only a header never kept reaches the engine, whose refusal the command prints: %s",
    async (_case, args, entries) => {
      mockEngine.setInjectionPolicy.mockRejectedValueOnce(VaultError.invalidInput(NEVER_KEPT_TEXT));
      await expect(run(["secret://k", ...args])).rejects.toThrow("process.exit");
      expect(written()).toEqual([[entries, "bot"]]);
      expect(spies.errorSpy.mock.calls).toEqual([[`Error: [INVALID_INPUT] ${NEVER_KEPT_TEXT}`]]);
      expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    },
  );
});
