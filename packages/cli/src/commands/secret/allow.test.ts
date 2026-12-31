import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Command } from "commander";
import type {
  ConnectionConfig,
  InjectionPolicy,
  RenderPolicy,
  SshBootstrapPolicy,
} from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";

const { mockEngine } = vi.hoisted(() => ({
  mockEngine: {
    getInjectionPolicy: vi.fn<() => Promise<InjectionPolicy>>(),
    setInjectionPolicy: vi.fn().mockResolvedValue(undefined),
    getConnectionConfig: vi.fn<() => Promise<ConnectionConfig | undefined>>(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

import { mergePolicy, registerSecretAllowCommand } from "./allow.js";
import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

const run = buildCli(
  (program) => registerSecretAllowCommand(program.command("secret")),
  ["secret", "allow"],
);

let spies: CliSpies;

beforeEach(() => {
  spies = spyCli();
});

afterEach(() => {
  spies.restore();
});

const STORED_POLICY: InjectionPolicy = {
  url_allowlist: [],
  command_allowlist: ["gh"],
  env_allowlist: [],
  host_allowlist: [],
  response_mode: "filtered",
  response_header_allowlist: [],
  network_isolation: false,
  fs_isolation: false,
  smtp_recipient_allowlist: [],
  imap_read_only: true,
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

const current: InjectionPolicy = {
  url_allowlist: ["https://api.github.com/*"],
  command_allowlist: ["gh"],
  env_allowlist: ["HOME"],
  host_allowlist: ["db.example.com:5432"],
  response_mode: "status_only",
  response_header_allowlist: ["Content-Type"],
  network_isolation: true,
  fs_isolation: true,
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

// The public key lines of core's injection/__fixtures__/ssh-public-keys.ts (ssh-keygen 10.0p2).
const HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx";
const KEY_A =
  "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=";
const KEY_B =
  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDiRlhkneupuv3jgo1YA59JtrC+7Q9ocZXT54nv4vvv+77sjQ4T/HHrNVmc0ia2WVSMzcUQiBdgrdSYHcUp4P1dlo0Y552j00fGAo1KeQX93kqrQCpIm3QnKeYE4LpWjkdBdKI0xDLiak2HfYfC63uqcz0tNIKO1nQdlETEGe7tSQyVV/2KrIf8fTfRCRzSEXVxb4wgiZmSp4dcBqYYAIYulxSnJQaJr/idz/Md+Adqsz0GQIuspKHhajbpDakIMx+pJYv9LeIyKVFsu0AJMvn+mcz5W5dQpjdd+ECnNj1Kt1+9afM5fXOwakSqPYkX3Z52c9V6Bi4yT4mXIKt5eMrPWkMivj6imynq8WCGWTgZeIH2rFCmfRTiJh4jd70gm7SHCw9As/XER4bcyawV8Wh13sHICyTFpIbtoSHkUFYMJ8fS59ALDICSjypVUL6qUKrhV1lkqfObz4hGJCXk1K2jiE+cuRaq7Bp5qfpmkKMx6KzrdbNeNcSMGV7h+EWTJ9U=";
const BLOCK: SshBootstrapPolicy = {
  host: "h1.example",
  port: 22,
  user: "ubuntu",
  host_keys: [HOST_KEY],
  install_keys: [KEY_A],
  sudoers: false,
};
const RENDER: RenderPolicy = {
  entries: [
    {
      name: "env",
      host: "h1.example",
      port: 22,
      user: "deploy",
      path: "/srv/app/.env",
      host_keys: [HOST_KEY],
      template: "TOKEN={{secret://bot-token}}\n",
    },
  ],
  approvals: [],
};
const HOST_KEY_TEXT =
  "Invalid host key: one of ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-rsa, ssh-mldsa44-ed25519, one space and its base64 key, nothing else";
const PUBLIC_KEY_TEXT =
  "Invalid public key: one of ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-rsa, ssh-mldsa44-ed25519, sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com, one space and its base64 key, nothing else";

describe("mergePolicy", () => {
  it("preserves omitted groups — a --url update cannot reset the response mode", () => {
    const merged = mergePolicy(current, { url: ["https://api.example.com/*"] });
    expect(merged.url_allowlist).toEqual(["https://api.example.com/*"]);
    expect(merged.command_allowlist).toEqual(["gh"]);
    expect(merged.env_allowlist).toEqual(["HOME"]);
    expect(merged.host_allowlist).toEqual(["db.example.com:5432"]);
    expect(merged.response_mode).toBe("status_only");
    expect(merged.response_header_allowlist).toEqual(["Content-Type"]);
    expect(merged.network_isolation).toBe(true);
  });

  it("keeps a stored network_isolation when both flags are absent", () => {
    const merged = mergePolicy(current, { command: ["git"] });
    expect(merged.network_isolation).toBe(true);
  });

  it("sets and clears network_isolation via the tri-state option", () => {
    const off = mergePolicy(current, { networkIsolation: false });
    expect(off.network_isolation).toBe(false);
    expect(off.response_mode).toBe("status_only");

    const on = mergePolicy({ ...current, network_isolation: false }, { networkIsolation: true });
    expect(on.network_isolation).toBe(true);
  });

  it("keeps a stored fs_isolation when both flags are absent", () => {
    const merged = mergePolicy(current, { command: ["git"] });
    expect(merged.fs_isolation).toBe(true);
  });

  it("sets and clears fs_isolation via the tri-state option", () => {
    const off = mergePolicy(current, { fsIsolation: false });
    expect(off.fs_isolation).toBe(false);
    expect(off.network_isolation).toBe(true);
    expect(off.response_mode).toBe("status_only");

    const on = mergePolicy({ ...current, fs_isolation: false }, { fsIsolation: true });
    expect(on.fs_isolation).toBe(true);
  });

  it("the two isolation flags move independently", () => {
    const merged = mergePolicy({ ...current, fs_isolation: false }, { fsIsolation: true });
    expect(merged.fs_isolation).toBe(true);
    expect(merged.network_isolation).toBe(true);
  });

  it("replaces a provided group wholesale", () => {
    const merged = mergePolicy(current, { command: ["git"] });
    expect(merged.command_allowlist).toEqual(["git"]);
    expect(merged.url_allowlist).toEqual(["https://api.github.com/*"]);
  });

  it("sets the response mode without touching the allowlists", () => {
    const merged = mergePolicy(current, { responseMode: "filtered" });
    expect(merged.response_mode).toBe("filtered");
    expect(merged.command_allowlist).toEqual(["gh"]);
    expect(merged.response_header_allowlist).toEqual(["Content-Type"]);
  });

  it("replaces the response header allowlist when provided", () => {
    const merged = mergePolicy(current, { responseHeader: ["X-Request-Id"] });
    expect(merged.response_header_allowlist).toEqual(["X-Request-Id"]);
    expect(merged.response_mode).toBe("status_only");
  });

  it("--clear resets the policy before applying the other flags", () => {
    const merged = mergePolicy(current, { clear: true, url: ["https://only.example.com/*"] });
    expect(merged).toEqual({
      url_allowlist: ["https://only.example.com/*"],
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
    });
  });

  it("--clear alone yields the default policy", () => {
    const merged = mergePolicy(current, { clear: true });
    expect(merged.response_mode).toBe("filtered");
    expect(merged.url_allowlist).toEqual([]);
    expect(merged.response_header_allowlist).toEqual([]);
  });

  it("keeps a stored render field", () => {
    const merged = mergePolicy({ ...current, render: RENDER }, { command: ["git"] });
    expect(merged.render).toEqual(RENDER);
  });

  it("--clear empties it", () => {
    const merged = mergePolicy({ ...current, render: RENDER }, { clear: true });
    expect(merged.render).toEqual({ entries: [], approvals: [] });
  });

  it("keeps a stored kept_response_headers and proxy_path_prefix, and --clear resets both", () => {
    const stored = {
      ...current,
      kept_response_headers: ["x-ratelimit-*"],
      proxy_path_prefix: "bot",
    };
    const merged = mergePolicy(stored, { url: ["https://api.example.com/*"] });
    expect(merged.kept_response_headers).toEqual(["x-ratelimit-*"]);
    expect(merged.proxy_path_prefix).toBe("bot");
    const cleared = mergePolicy(stored, { clear: true });
    expect(cleared.kept_response_headers).toEqual([]);
    expect(cleared.proxy_path_prefix).toBeNull();
  });

  it("keeps a stored smtp_recipient_allowlist when --recipient is absent", () => {
    const merged = mergePolicy(
      { ...current, smtp_recipient_allowlist: ["a@b.c"] },
      { command: ["git"] },
    );
    expect(merged.smtp_recipient_allowlist).toEqual(["a@b.c"]);
  });

  it("--recipient adds to the stored allowlist instead of replacing it", () => {
    const merged = mergePolicy(
      { ...current, smtp_recipient_allowlist: ["a@b.c"] },
      { recipient: ["*@d.e"] },
    );
    expect(merged.smtp_recipient_allowlist).toEqual(["a@b.c", "*@d.e"]);
  });

  it("--recipient dedupes a pattern already present in the stored allowlist", () => {
    const merged = mergePolicy(
      { ...current, smtp_recipient_allowlist: ["a@b.c"] },
      { recipient: ["a@b.c"] },
    );
    expect(merged.smtp_recipient_allowlist).toEqual(["a@b.c"]);
  });

  it("--clear empties the recipient allowlist before a new --recipient is added", () => {
    const merged = mergePolicy(
      { ...current, smtp_recipient_allowlist: ["a@b.c"] },
      { clear: true, recipient: ["*@d.e"] },
    );
    expect(merged.smtp_recipient_allowlist).toEqual(["*@d.e"]);
  });

  it("keeps a stored imap_read_only when both flags are absent", () => {
    const merged = mergePolicy({ ...current, imap_read_only: true }, { command: ["git"] });
    expect(merged.imap_read_only).toBe(true);
  });

  it("sets and clears imap_read_only via the tri-state option", () => {
    const off = mergePolicy({ ...current, imap_read_only: true }, { imapReadOnly: false });
    expect(off.imap_read_only).toBe(false);

    const on = mergePolicy({ ...current, imap_read_only: false }, { imapReadOnly: true });
    expect(on.imap_read_only).toBe(true);
  });

  it("the recipient allowlist and imap_read_only move independently of the other groups", () => {
    const merged = mergePolicy(
      { ...current, smtp_recipient_allowlist: ["a@b.c"], imap_read_only: false },
      { recipient: ["*@d.e"], imapReadOnly: true },
    );
    expect(merged.smtp_recipient_allowlist).toEqual(["a@b.c", "*@d.e"]);
    expect(merged.imap_read_only).toBe(true);
    expect(merged.command_allowlist).toEqual(["gh"]);
  });
});

describe("secret allow command — interpreter acknowledgement pass-through", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, command_allowlist: [] });
  });

  it("--acknowledge-interpreter passes acknowledge_interpreters: true to the engine", async () => {
    await run(["secret://k", "--command", "python", "--acknowledge-interpreter"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ command_allowlist: ["python"] }),
      { acknowledge_interpreters: true },
      undefined,
    );
  });

  it("defaults acknowledge_interpreters to false when the flag is absent", async () => {
    await run(["secret://k", "--command", "gh"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ command_allowlist: ["gh"] }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("renders a schema refusal value-free through the shared renderer", async () => {
    await expect(run(["secret://k", "--response-mode", "bogus"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("response_mode: must be one of full, filtered, status_only"),
    );
    expect(spies.errorSpy).not.toHaveBeenCalledWith(expect.stringContaining("bogus"));
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow command — network isolation flags", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, network_isolation: true });
  });

  it("--network-isolation alone is a set (not a show) and lands as true", async () => {
    await run(["secret://k", "--network-isolation"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ network_isolation: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--no-network-isolation clears the stored requirement", async () => {
    await run(["secret://k", "--no-network-isolation"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ network_isolation: false }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("keeps the stored true when neither spelling is passed (commander tri-state pin)", async () => {
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ network_isolation: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });
});

describe("secret allow command — filesystem isolation flags", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, fs_isolation: true });
  });

  it("--fs-isolation alone is a set (not a show) and lands as true", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    await run(["secret://k", "--fs-isolation"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ fs_isolation: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--no-fs-isolation clears the stored requirement", async () => {
    await run(["secret://k", "--no-fs-isolation"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ fs_isolation: false }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("keeps the stored true when neither spelling is passed (commander tri-state pin)", async () => {
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ fs_isolation: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--clear resets a stored fs_isolation to false", async () => {
    await run(["secret://k", "--clear"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ fs_isolation: false }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });
});

describe("secret allow command — recipient allowlist flag (v1.3)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      smtp_recipient_allowlist: ["a@b.c"],
    });
  });

  it("--recipient is a set (not a show) and merges additively with the stored list", async () => {
    await run(["secret://k", "--recipient", "*@d.e"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ smtp_recipient_allowlist: ["a@b.c", "*@d.e"] }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--clear followed by --recipient starts from an empty allowlist", async () => {
    await run(["secret://k", "--clear", "--recipient", "*@d.e"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ smtp_recipient_allowlist: ["*@d.e"] }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });
});

describe("secret allow command — imap read-only flag (v1.3)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
  });

  it("--imap-read-only alone is a set (not a show) and lands as true", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, imap_read_only: false });
    await run(["secret://k", "--imap-read-only"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ imap_read_only: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--no-imap-read-only clears the stored requirement", async () => {
    await run(["secret://k", "--no-imap-read-only"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ imap_read_only: false }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("keeps the stored true when neither spelling is passed (commander tri-state pin)", async () => {
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ imap_read_only: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });
});

describe("secret allow command — strict tree exit flag", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, strict_tree_exit: true });
  });

  it("--strict-tree-exit alone is a set (not a show) and lands as true", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, strict_tree_exit: false });
    await run(["secret://k", "--strict-tree-exit"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ strict_tree_exit: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--strict-tree-exit's help names what escapes it on POSIX", () => {
    const secret = new Command().command("secret");
    registerSecretAllowCommand(secret);
    const allow = secret.commands.find((c) => c.name() === "allow");
    expect(allow?.options.find((o) => o.long === "--strict-tree-exit")?.description).toMatch(
      /; POSIX kills the child's process group after it exits, which a descendant that called setsid and what sudo, doas or su runs under another account escape$/,
    );
  });

  it("--no-strict-tree-exit clears the stored requirement", async () => {
    await run(["secret://k", "--no-strict-tree-exit"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ strict_tree_exit: false }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("keeps the stored true when neither spelling is passed (commander tri-state pin)", async () => {
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      expect.objectContaining({ strict_tree_exit: true }),
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("mergePolicy: --clear resets it to false unless the flag re-asserts it", () => {
    expect(
      mergePolicy({ ...STORED_POLICY, strict_tree_exit: true }, { clear: true }).strict_tree_exit,
    ).toBe(false);
    expect(
      mergePolicy(
        { ...STORED_POLICY, strict_tree_exit: false },
        { clear: true, strictTreeExit: true },
      ).strict_tree_exit,
    ).toBe(true);
  });

  it("a bare `secret allow <handle>` is a show: the stored policy printed, nothing set", async () => {
    await run(["secret://k"]);
    expect(mockEngine.getInjectionPolicy).toHaveBeenCalledTimes(1);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
    expect(spies.logSpy).toHaveBeenCalledWith(
      JSON.stringify({ ...STORED_POLICY, strict_tree_exit: true }, null, 2),
    );
  });
});

describe("secret allow command — post-quantum key exchange flag", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, pq_key_exchange: true });
  });

  it("--pq-key-exchange alone is a set (not a show): the whole policy lands with pq_key_exchange: true", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    await run(["secret://k", "--pq-key-exchange"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, pq_key_exchange: true },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Injection policy updated (secret://k)"]]);
  });

  it("--no-pq-key-exchange alone clears the stored requirement", async () => {
    await run(["secret://k", "--no-pq-key-exchange"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, pq_key_exchange: false },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
  });

  it("keeps the stored true when neither spelling is passed (commander tri-state pin)", async () => {
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        {
          ...STORED_POLICY,
          url_allowlist: ["https://api.example.com/*"],
          pq_key_exchange: true,
        },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
  });

  it("mergePolicy: --clear resets it to false unless the flag re-asserts it", () => {
    expect(
      mergePolicy({ ...STORED_POLICY, pq_key_exchange: true }, { clear: true }).pq_key_exchange,
    ).toBe(false);
    expect(
      mergePolicy({ ...STORED_POLICY }, { clear: true, pqKeyExchange: true }).pq_key_exchange,
    ).toBe(true);
  });

  it("the pair's help says what is required, what a use without it answers and what it cannot stand beside", () => {
    const secret = new Command().command("secret");
    registerSecretAllowCommand(secret);
    const allow = secret.commands.find((c) => c.name() === "allow");
    const help = (flag: string) => allow?.options.find((o) => o.long === flag)?.description;
    expect(help("--pq-key-exchange")).toBe(
      "Require a post-quantum (hybrid) key exchange at every connection the vault itself opens to a target for this secret (TLS 1.3 with an ML-KEM hybrid group, ssh with an ML-KEM hybrid exchange, from OpenSSH 9.9 on); a use that cannot have one is refused (cannot stand beside --ssh-agent-socket)",
    );
    expect(help("--no-pq-key-exchange")).toBe(
      "Remove a stored post-quantum key-exchange requirement",
    );
  });
});

describe("secret allow command — egress proxy opt-in", () => {
  const GITHUB = ["https://api.github.com/*"];

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, url_allowlist: GITHUB });
  });

  it("--proxy alone is a set (not a show): the whole policy lands with proxy: true", async () => {
    await run(["secret://k", "--proxy"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, url_allowlist: GITHUB, proxy: true },
      { acknowledge_interpreters: false },
      undefined,
    );
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Injection policy updated (secret://k)"]]);
  });

  it("--no-proxy clears a stored opt-in", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      url_allowlist: GITHUB,
      proxy: true,
    });
    await run(["secret://k", "--no-proxy"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, url_allowlist: GITHUB, proxy: false },
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("keeps a stored opt-in when neither spelling is passed (commander tri-state pin)", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, proxy: true });
    await run(["secret://k", "--url", "https://api.example.com/*"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, url_allowlist: ["https://api.example.com/*"], proxy: true },
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--proxy on a secret that allowlists no URL notes that the proxy brokers it to no origin", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    await run(["secret://k", "--proxy"]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Note: secret://k is open to the egress proxy but allowlists no URL — the proxy brokers it to no origin until --url <pattern> adds one.",
      ],
      ["OK: Injection policy updated (secret://k)"],
    ]);
  });

  it.each<{ written: string; stored: Partial<InjectionPolicy>; args: string[] }>([
    {
      written: "--proxy-path bot on a secret without the proxy opt-in",
      stored: {},
      args: ["--proxy-path", "bot"],
    },
    {
      written: "--no-proxy on a secret that keeps a stored prefix",
      stored: { proxy: true, proxy_path_prefix: "" },
      args: ["--no-proxy"],
    },
  ])(
    "a merged policy that names a path position without the proxy opt-in is noted as brokered nowhere: $written",
    async ({ stored, args }) => {
      mockEngine.getInjectionPolicy.mockResolvedValue({
        ...STORED_POLICY,
        url_allowlist: GITHUB,
        ...stored,
      });
      await run(["secret://k", ...args]);
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          "Note: secret://k names a path position but is not open to the egress proxy — the proxy brokers it nowhere until --proxy opts it in.",
        ],
        ["OK: Injection policy updated (secret://k)"],
      ]);
    },
  );

  it.each<{ written: string; stored: Partial<InjectionPolicy>; args: string[] }>([
    {
      written: "--proxy-path bot beside --proxy",
      stored: {},
      args: ["--proxy-path", "bot", "--proxy"],
    },
    {
      written: "--proxy-path bot on a secret with a stored proxy opt-in",
      stored: { proxy: true },
      args: ["--proxy-path", "bot"],
    },
    {
      written: "--no-proxy-path on a secret without the proxy opt-in",
      stored: { proxy_path_prefix: "bot" },
      args: ["--no-proxy-path"],
    },
  ])(
    "no note where the merged policy has the proxy opt-in or names no path position: $written",
    async ({ stored, args }) => {
      mockEngine.getInjectionPolicy.mockResolvedValue({
        ...STORED_POLICY,
        url_allowlist: GITHUB,
        ...stored,
      });
      await run(["secret://k", ...args]);
      expect(spies.errorSpy.mock.calls).toEqual([["OK: Injection policy updated (secret://k)"]]);
    },
  );

  it("mergePolicy: --clear resets proxy to false unless --proxy re-asserts it", () => {
    expect(mergePolicy({ ...STORED_POLICY, proxy: true }, { clear: true }).proxy).toBe(false);
    expect(mergePolicy({ ...STORED_POLICY }, { clear: true, proxy: true }).proxy).toBe(true);
  });
});

describe("secret allow command — ssh-agent socket opt-in", () => {
  const PINNED: ConnectionConfig = {
    ssh: {
      known_hosts: [
        "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOCrwIj6+onGT6amn11WaE7DBDJU/Zcim3GZknGAAwyw",
      ],
    },
  };
  const HOST_NOTE =
    "Note: secret://k is open to the ssh-agent socket but allowlists no host — the socket signs with it for no host until --host <pattern> adds one.";
  const PIN_NOTE =
    "Note: secret://k is open to the ssh-agent socket but pins no host key — the socket signs with it for no host until secret connection secret://k --known-host <line> pins one.";

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      host_allowlist: ["github.com"],
    });
    mockEngine.getConnectionConfig.mockResolvedValue(PINNED);
  });

  it("--ssh-agent-socket alone is a set (not a show): the whole policy lands with ssh_agent_socket: true", async () => {
    await run(["secret://k", "--ssh-agent-socket"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, host_allowlist: ["github.com"], ssh_agent_socket: true },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
    // The pin is read with the merge read's caller, before the write.
    expect(mockEngine.getConnectionConfig.mock.calls).toEqual([["secret://k", undefined]]);
    const [read] = mockEngine.getConnectionConfig.mock.invocationCallOrder;
    const [write] = mockEngine.setInjectionPolicy.mock.invocationCallOrder;
    expect(read as number).toBeLessThan(write as number);
    expect(spies.errorSpy.mock.calls).toEqual([["OK: Injection policy updated (secret://k)"]]);
  });

  it("--no-ssh-agent-socket clears a stored opt-in and reads no connection config", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      host_allowlist: ["github.com"],
      ssh_agent_socket: true,
    });
    await run(["secret://k", "--no-ssh-agent-socket"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, host_allowlist: ["github.com"], ssh_agent_socket: false },
      { acknowledge_interpreters: false },
      undefined,
    );
    expect(mockEngine.getConnectionConfig).toHaveBeenCalledTimes(0);
  });

  it("keeps a stored opt-in when neither spelling is passed (commander tri-state pin)", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, ssh_agent_socket: true });
    await run(["secret://k", "--host", "gitlab.com"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, host_allowlist: ["gitlab.com"], ssh_agent_socket: true },
      { acknowledge_interpreters: false },
      undefined,
    );
    expect(mockEngine.getConnectionConfig).toHaveBeenCalledTimes(0);
  });

  it("--ssh-agent-socket on a secret that allowlists no host notes that the socket signs for no host", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    await run(["secret://k", "--ssh-agent-socket"]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [HOST_NOTE],
      ["OK: Injection policy updated (secret://k)"],
    ]);
  });

  it("--ssh-agent-socket on a secret that pins no host key notes it, naming secret connection --known-host", async () => {
    mockEngine.getConnectionConfig.mockResolvedValue(undefined);
    await run(["secret://k", "--ssh-agent-socket"]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [PIN_NOTE],
      ["OK: Injection policy updated (secret://k)"],
    ]);
  });

  it("--ssh-agent-socket with neither prints both notes, the allowlist's first", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    mockEngine.getConnectionConfig.mockResolvedValue({ database: { tls_mode: "require" } });
    await run(["secret://k", "--ssh-agent-socket"]);
    expect(spies.errorSpy.mock.calls).toEqual([
      [HOST_NOTE],
      [PIN_NOTE],
      ["OK: Injection policy updated (secret://k)"],
    ]);
  });

  it("mergePolicy: --clear resets ssh_agent_socket to false unless --ssh-agent-socket re-asserts it", () => {
    expect(
      mergePolicy({ ...STORED_POLICY, ssh_agent_socket: true }, { clear: true }).ssh_agent_socket,
    ).toBe(false);
    expect(
      mergePolicy({ ...STORED_POLICY }, { clear: true, sshAgentSocket: true }).ssh_agent_socket,
    ).toBe(true);
  });
});

// getting-started documents `--host <pattern>`
// and `--env <name>`; each parsed by the command lands in the engine call.
describe("secret allow command — host and env allowlist flags", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
  });

  it("repeated --host replaces host_allowlist in the engine call, nothing else changed", async () => {
    await run(["secret://k", "--host", "127.0.0.1:5432", "--host", "localhost"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, host_allowlist: ["127.0.0.1:5432", "localhost"] },
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("repeated --env replaces env_allowlist in the engine call, nothing else changed", async () => {
    await run(["secret://k", "--env", "HOME", "--env", "LANG"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, env_allowlist: ["HOME", "LANG"] },
      { acknowledge_interpreters: false },
      undefined,
    );
  });
});

describe("secret allow command — local directories", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      local_dirs: ["/srv/old"],
    });
  });

  it("repeated --local-dir replaces local_dirs in the engine call, nothing else changed", async () => {
    await run(["secret://k", "--local-dir", "/srv/out", "--local-dir", "C:\\data"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledWith(
      "secret://k",
      { ...STORED_POLICY, local_dirs: ["/srv/out", "C:\\data"] },
      { acknowledge_interpreters: false },
      undefined,
    );
  });

  it("--clear resets it", () => {
    expect(
      mergePolicy({ ...STORED_POLICY, local_dirs: ["/srv/old"] }, { clear: true }).local_dirs,
    ).toEqual([]);
    expect(
      mergePolicy(
        { ...STORED_POLICY, local_dirs: ["/srv/old"] },
        { clear: true, localDir: ["/srv/out"] },
      ).local_dirs,
    ).toEqual(["/srv/out"]);
  });

  it.each([
    ["", "Error: [INVALID_INPUT] --local-dir: empty path"],
    ["-x", "Error: [INVALID_INPUT] --local-dir: a flag, not a path"],
  ])("refuses the value %j before the vault is opened", async (value, line) => {
    await expect(run(["secret://k", "--local-dir", value])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it("--sftp-local-dir is an unknown option", async () => {
    await expect(run(["secret://k", "--sftp-local-dir", "/srv/out"])).rejects.toMatchObject({
      code: "commander.unknownOption",
      exitCode: 1,
      message: "error: unknown option '--sftp-local-dir'",
    });
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow command — a flag after --response-header", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, proxy: true });
  });

  it.each<[string, string[]]>([
    ["--no-proxy taken as the header name", ["--response-header", "--no-proxy"]],
    ["--show taken as the header name", ["--response-header", "--show"]],
    [
      "a later --response-header taking --network-isolation",
      ["--response-header", "Content-Type", "--response-header", "--network-isolation"],
    ],
  ])("refused before the vault opens: %s", async (_case, args) => {
    await expect(run(["secret://k", ...args])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Error: [INVALID_INPUT] --response-header: a flag, not a header name"],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow command — a flag after --command, --url or --host", () => {
  const COMMAND_LINE = "Error: [INVALID_INPUT] --command: a flag, not a command";
  const URL_LINE = "Error: [INVALID_INPUT] --url: a flag, not a URL pattern";
  const HOST_LINE = "Error: [INVALID_INPUT] --host: a flag, not a host";

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY, proxy: true });
  });

  it.each<[string, string[], string]>([
    ["--no-proxy taken as the command", ["--command", "--no-proxy"], COMMAND_LINE],
    ["--show taken as the URL pattern", ["--url", "--show"], URL_LINE],
    ["--network-isolation taken as the host", ["--host", "--network-isolation"], HOST_LINE],
    [
      "a later --command taking --no-proxy",
      ["--command", "gh", "--command", "--no-proxy"],
      COMMAND_LINE,
    ],
    [
      "a later --url taking --show",
      ["--url", "https://api.example.com/*", "--url", "--show"],
      URL_LINE,
    ],
    [
      "a later --host taking --network-isolation",
      ["--host", "db.example.com:5432", "--host", "--network-isolation"],
      HOST_LINE,
    ],
    ["--command=-x", ["--command=-x"], COMMAND_LINE],
    ["--url=-x", ["--url=-x"], URL_LINE],
    ["--host=-x", ["--host=-x"], HOST_LINE],
  ])("refused before the vault opens: %s", async (_case, args, line) => {
    await expect(run(["secret://k", ...args])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it("a value with a dash behind its first character is stored as given", async () => {
    await run([
      "secret://k",
      "--command",
      "git-lfs",
      "--url",
      "https://my-api.example.com/a-b/-/*",
      "--host",
      "my-db.example.com:5432",
    ]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        {
          ...STORED_POLICY,
          proxy: true,
          command_allowlist: ["git-lfs"],
          url_allowlist: ["https://my-api.example.com/a-b/-/*"],
          host_allowlist: ["my-db.example.com:5432"],
        },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
  });
});

describe("secret allow command — the ssh bootstrap block", () => {
  const STORED_BLOCK: InjectionPolicy = { ...STORED_POLICY, ssh_bootstrap: BLOCK };
  const blocksWritten = (): unknown[] =>
    mockEngine.setInjectionPolicy.mock.calls.map(
      (call) => (call[1] as InjectionPolicy).ssh_bootstrap,
    );

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_BLOCK });
  });

  it("the bootstrap flags set a block on a secret without one: port 22 and no sudoers by default", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    await run([
      "secret://k",
      "--bootstrap-host",
      "h1.example",
      "--bootstrap-user",
      "ubuntu",
      "--bootstrap-host-key",
      HOST_KEY,
      "--bootstrap-key",
      KEY_A,
    ]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        {
          ...STORED_POLICY,
          ssh_bootstrap: {
            host: "h1.example",
            port: 22,
            user: "ubuntu",
            host_keys: [HOST_KEY],
            install_keys: [KEY_A],
            sudoers: false,
          },
        },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
  });

  it("one bootstrap flag replaces its part of a stored block, nothing else", async () => {
    await run(["secret://k", "--bootstrap-key", KEY_B]);
    await run(["secret://k", "--bootstrap-port", "2222"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED_POLICY, ssh_bootstrap: { ...BLOCK, install_keys: [KEY_B] } },
        { acknowledge_interpreters: false },
        undefined,
      ],
      [
        "secret://k",
        { ...STORED_POLICY, ssh_bootstrap: { ...BLOCK, port: 2222 } },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
  });

  it("--bootstrap-sudoers and --no-bootstrap-sudoers set and clear the opt-in; neither keeps it (commander tri-state pin)", async () => {
    await run(["secret://k", "--bootstrap-sudoers"]);
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      ssh_bootstrap: { ...BLOCK, sudoers: true },
    });
    await run(["secret://k", "--no-bootstrap-sudoers"]);
    await run(["secret://k", "--bootstrap-user", "deploy"]);
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_BLOCK });
    await run(["secret://k", "--bootstrap-user", "deploy"]);
    expect(blocksWritten()).toEqual([
      { ...BLOCK, sudoers: true },
      { ...BLOCK, sudoers: false },
      { ...BLOCK, user: "deploy", sudoers: true },
      { ...BLOCK, user: "deploy", sudoers: false },
    ]);
  });

  it("--clear-bootstrap removes the block and nothing else", async () => {
    await run(["secret://k", "--clear-bootstrap"]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      ["secret://k", { ...STORED_POLICY }, { acknowledge_interpreters: false }, undefined],
    ]);
  });

  it("--clear resets the block to null unless bootstrap flags rebuild it", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({
      ...STORED_POLICY,
      ssh_bootstrap: { ...BLOCK, port: 2222, sudoers: true },
    });
    await run(["secret://k", "--clear"]);
    await run([
      "secret://k",
      "--clear",
      "--bootstrap-host",
      "h2.example",
      "--bootstrap-user",
      "deploy",
      "--bootstrap-host-key",
      KEY_B,
      "--bootstrap-key",
      KEY_B,
    ]);
    expect(blocksWritten()).toEqual([
      null,
      {
        host: "h2.example",
        port: 22,
        user: "deploy",
        host_keys: [KEY_B],
        install_keys: [KEY_B],
        sudoers: false,
      },
    ]);
  });

  it("a part on a secret without a block is refused naming what the block lacks, nothing written", async () => {
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED_POLICY });
    await expect(run(["secret://k", "--bootstrap-key", KEY_A])).rejects.toThrow("process.exit");
    const stderr = spies.stderr();
    expect(stderr).toMatch(/^Error: \[SCHEMA_VALIDATION_ERROR\] /);
    expect(stderr).toContain("ssh_bootstrap.host: ");
    expect(stderr).toContain("ssh_bootstrap.user: ");
    expect(stderr).toContain("ssh_bootstrap.host_keys: ");
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it.each<[string, string[], string]>([
    [
      "--clear-bootstrap beside bootstrap flags",
      ["--clear-bootstrap", "--bootstrap-host", "h", "--bootstrap-key", KEY_A],
      "Error: [INVALID_INPUT] --clear-bootstrap conflicts with --bootstrap-host, --bootstrap-key",
    ],
    [
      "a port that is no decimal number",
      ["--bootstrap-port", "0x16"],
      'Error: [INVALID_INPUT] Invalid bootstrap-port "0x16". Must be 1-65535.',
    ],
    [
      "an IPv4 host in another spelling",
      ["--bootstrap-host", "127.1"],
      "Error: [SCHEMA_VALIDATION_ERROR] host: Invalid host: an IPv4 address only as four decimal numbers 0-255 without leading zeros",
    ],
    [
      "a .pub line with its comment",
      ["--bootstrap-key", `${KEY_A} me@laptop`],
      `Error: [SCHEMA_VALIDATION_ERROR] install_keys.0: ${PUBLIC_KEY_TEXT}`,
    ],
    [
      "an ssh-keyscan line",
      ["--bootstrap-host-key", `h1.example ${HOST_KEY}`],
      `Error: [SCHEMA_VALIDATION_ERROR] host_keys.0: ${HOST_KEY_TEXT}`,
    ],
  ])("refused before the vault opens: %s", async (_case, args, line) => {
    await expect(run(["secret://k", ...args])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });

  it.each<[string, string[], string, RegExp]>([
    [
      "a .pub line with its comment",
      ["--bootstrap-key", `${KEY_A} me@laptop`],
      KEY_A,
      /^Error: \[SCHEMA_VALIDATION_ERROR\] install_keys\.0: Invalid public key: one of [^\n]+, one space and its base64 key, nothing else$/,
    ],
    [
      "an ssh-keyscan line",
      ["--bootstrap-host-key", `h1.example ${HOST_KEY}`],
      HOST_KEY,
      /^Error: \[SCHEMA_VALIDATION_ERROR\] host_keys\.0: Invalid host key: one of [^\n]+, one space and its base64 key, nothing else$/,
    ],
  ])(
    "a refusal names the form and never echoes the pasted line: %s",
    async (_case, args, key, form) => {
      await expect(run(["secret://k", ...args])).rejects.toThrow("process.exit");
      const stderr = spies.stderr();
      expectAbsent(stderr, key.split(" ")[1] as string, "the refusal");
      expect(stderr).toMatch(form);
    },
  );
});

describe("secret allow command — each of the 19 flag groups alone is a set", () => {
  const STORED: InjectionPolicy = { ...STORED_POLICY, imap_read_only: false };

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED });
    mockEngine.getConnectionConfig.mockResolvedValue(undefined);
  });

  it.each<{ flag: string; args: string[]; set: Partial<InjectionPolicy> }>([
    { flag: "--command", args: ["--command", "git"], set: { command_allowlist: ["git"] } },
    {
      flag: "--url",
      args: ["--url", "https://api.example.com/*"],
      set: { url_allowlist: ["https://api.example.com/*"] },
    },
    { flag: "--host", args: ["--host", "localhost"], set: { host_allowlist: ["localhost"] } },
    { flag: "--env", args: ["--env", "HOME"], set: { env_allowlist: ["HOME"] } },
    {
      flag: "--response-header",
      args: ["--response-header", "Content-Type"],
      set: { response_header_allowlist: ["Content-Type"] },
    },
    {
      flag: "--response-mode",
      args: ["--response-mode", "status_only"],
      set: { response_mode: "status_only" },
    },
    {
      flag: "--network-isolation",
      args: ["--network-isolation"],
      set: { network_isolation: true },
    },
    { flag: "--fs-isolation", args: ["--fs-isolation"], set: { fs_isolation: true } },
    {
      flag: "--recipient",
      args: ["--recipient", "*@d.e"],
      set: { smtp_recipient_allowlist: ["*@d.e"] },
    },
    { flag: "--imap-read-only", args: ["--imap-read-only"], set: { imap_read_only: true } },
    { flag: "--strict-tree-exit", args: ["--strict-tree-exit"], set: { strict_tree_exit: true } },
    { flag: "--proxy", args: ["--proxy"], set: { proxy: true } },
    { flag: "--ssh-agent-socket", args: ["--ssh-agent-socket"], set: { ssh_agent_socket: true } },
    { flag: "--pq-key-exchange", args: ["--pq-key-exchange"], set: { pq_key_exchange: true } },
    {
      flag: "--keep-response-header",
      args: ["--keep-response-header", "X-RateLimit-Remaining"],
      set: { kept_response_headers: ["x-ratelimit-remaining"] },
    },
    {
      flag: "--no-keep-response-header",
      args: ["--no-keep-response-header"],
      set: { kept_response_headers: [] },
    },
    { flag: "--proxy-path", args: ["--proxy-path"], set: { proxy_path_prefix: "" } },
    { flag: "--no-proxy-path", args: ["--no-proxy-path"], set: { proxy_path_prefix: null } },
    { flag: "--local-dir", args: ["--local-dir", "/srv/out"], set: { local_dirs: ["/srv/out"] } },
    { flag: "--clear", args: ["--clear"], set: { command_allowlist: [] } },
    { flag: "--clear-bootstrap", args: ["--clear-bootstrap"], set: { ssh_bootstrap: null } },
  ])("$flag alone is a set, not a show", async ({ args, set }) => {
    await run(["secret://k", ...args]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      ["secret://k", { ...STORED, ...set }, { acknowledge_interpreters: false }, undefined],
    ]);
    expect(spies.stdout()).toBe("");
  });

  it("--acknowledge-interpreter alone is a show, not a set", async () => {
    await run(["secret://k", "--acknowledge-interpreter"]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
    expect(spies.stdout()).toBe(JSON.stringify(STORED, null, 2));
  });
});

describe("secret allow command — each bootstrap flag alone is a set on a stored block", () => {
  const STORED: InjectionPolicy = { ...STORED_POLICY, ssh_bootstrap: BLOCK };

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED });
  });

  it.each<{ flag: string; args: string[]; set: Partial<SshBootstrapPolicy> }>([
    {
      flag: "--bootstrap-host",
      args: ["--bootstrap-host", "h2.example"],
      set: { host: "h2.example" },
    },
    { flag: "--bootstrap-port", args: ["--bootstrap-port", "2222"], set: { port: 2222 } },
    { flag: "--bootstrap-user", args: ["--bootstrap-user", "deploy"], set: { user: "deploy" } },
    {
      flag: "--bootstrap-host-key",
      args: ["--bootstrap-host-key", KEY_B],
      set: { host_keys: [KEY_B] },
    },
    { flag: "--bootstrap-key", args: ["--bootstrap-key", KEY_B], set: { install_keys: [KEY_B] } },
    { flag: "--bootstrap-sudoers", args: ["--bootstrap-sudoers"], set: { sudoers: true } },
  ])("$flag alone is a set, not a show", async ({ args, set }) => {
    await run(["secret://k", ...args]);
    expect(mockEngine.setInjectionPolicy.mock.calls).toEqual([
      [
        "secret://k",
        { ...STORED, ssh_bootstrap: { ...BLOCK, ...set } },
        { acknowledge_interpreters: false },
        undefined,
      ],
    ]);
    expect(spies.stdout()).toBe("");
  });
});

describe("secret allow command — a render entry stored with an over-long slot", () => {
  const TEMPLATE_TEXT =
    "Invalid template: every {{ must open a slot {{secret://name}} or {{secret://project/name}}, at most 16 slots";
  const STORED: InjectionPolicy = {
    ...STORED_POLICY,
    render: {
      entries: [
        {
          name: "long",
          host: "h1.example",
          port: 22,
          user: "deploy",
          path: "/srv/app/.env",
          host_keys: [HOST_KEY],
          template: `{{secret://${"n".repeat(256)}}}`,
        },
      ],
      approvals: [],
    },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue({ ...STORED });
  });

  it("a stored over-long slot refuses the write", async () => {
    await expect(run(["secret://k", "--command", "git"])).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [`Error: [SCHEMA_VALIDATION_ERROR] render.entries.0.template: ${TEMPLATE_TEXT}`],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("secret allow --show prints the policy through the JSON escape", () => {
  const SHOWN: InjectionPolicy = {
    ...STORED_POLICY,
    url_allowlist: ["https://h.example/\u001b[2K\u202e\nC:\\x \u0430*"],
    render: {
      entries: [
        {
          ...(RENDER.entries[0] as RenderPolicy["entries"][number]),
          path: "/srv/app/my\u3164env\u2800",
          template: "A=\u0085\u202e\ufe0f\u0430\nTOKEN={{secret://bot-token}}\n",
        },
      ],
      approvals: [],
    },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockEngine.getInjectionPolicy.mockResolvedValue(structuredClone(SHOWN));
  });

  it("writes what JSON leaves raw as JSON escapes, and the text parses back to the stored policy", async () => {
    await run(["secret://k", "--show"]);

    const [printed = ""] = spies.logSpy.mock.calls.map(([line]) => String(line));
    expect(spies.logSpy.mock.calls).toHaveLength(1);
    expect(printed).toContain('"https://h.example/\\u001b[2K\\u202e\\nC:\\\\x \u0430*"');
    expect(printed).toContain('"path": "/srv/app/my\\u3164env\\u2800"');
    expect(printed).toContain('"template": "A=\\u0085\\u202e\\ufe0f\u0430\\nTOKEN=');
    expect(
      ["\u0085", "\u202e", "\u3164", "\u2800", "\ufe0f"].some((char) => printed.includes(char)),
    ).toBe(false);
    expect(JSON.parse(printed)).toStrictEqual(SHOWN);
    expect(mockEngine.setInjectionPolicy).toHaveBeenCalledTimes(0);
  });
});
