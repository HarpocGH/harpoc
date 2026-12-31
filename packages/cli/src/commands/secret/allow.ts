import type { Command } from "commander";
import type {
  ConnectionConfig,
  InjectionPolicy,
  ResponseMode,
  SshBootstrapPolicy,
} from "@harpoc/shared";
import {
  injectionPolicyInputSchema,
  keptResponseHeadersSchema,
  proxyPathPrefixSchema,
  renderSchemaIssues,
  sshBootstrapPolicySchema,
  VaultError,
} from "@harpoc/shared";
import { resolveVaultDir, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { handleError, printJson, printSuccess } from "../../utils/output.js";
import { parseIntOption } from "../../utils/options.js";
import { MAX_PORT, MIN_PORT } from "../../utils/option-bounds.js";
import { resolveTokenCallerForHandle, TOKEN_OPTION_DESCRIPTION } from "../../utils/token-caller.js";
import { restModeOf, runRestMode } from "../../utils/rest-mode.js";
import { readablePolicy } from "../../utils/policy-answer.js";

function collect(value: string, acc: string[]): string[] {
  acc.push(value);
  return acc;
}

/** What the kept-header pair gave: every `--keep-response-header` entry, and whether `--no-keep-response-header` stood among them. */
export interface KeptHeaderFlags {
  entries: string[];
  emptied: boolean;
}

function collectKept(value: string, given: KeptHeaderFlags | undefined): KeptHeaderFlags {
  return { entries: [...(given?.entries ?? []), value], emptied: given?.emptied ?? false };
}

/** Commander hands the parser of a flag without a value the value before it, so the pair is told apart in either order. */
function emptyKept(_value: string, given: KeptHeaderFlags | undefined): KeptHeaderFlags {
  return { entries: given?.entries ?? [], emptied: true };
}

export interface AllowOptions {
  command?: string[];
  url?: string[];
  env?: string[];
  host?: string[];
  responseMode?: string;
  responseHeader?: string[];
  /** Tri-state: true (--network-isolation), false (--no-network-isolation), undefined (keep stored). */
  networkIsolation?: boolean;
  /** Tri-state: true (--fs-isolation), false (--no-fs-isolation), undefined (keep stored). */
  fsIsolation?: boolean;
  /** Additive: provided patterns are added to the stored allowlist, not replaced. */
  recipient?: string[];
  /** Tri-state: true (--imap-read-only), false (--no-imap-read-only), undefined (keep stored). */
  imapReadOnly?: boolean;
  /** Tri-state: true (--strict-tree-exit), false (--no-strict-tree-exit), undefined (keep stored). */
  strictTreeExit?: boolean;
  /** Tri-state: true (--proxy), false (--no-proxy), undefined (keep stored). */
  proxy?: boolean;
  /** Tri-state: true (--ssh-agent-socket), false (--no-ssh-agent-socket), undefined (keep stored). */
  sshAgentSocket?: boolean;
  /** Tri-state: true (--pq-key-exchange), false (--no-pq-key-exchange), undefined (keep stored). */
  pqKeyExchange?: boolean;
  /** The entries replace the stored list, `emptied` empties it, undefined keeps it. */
  keepResponseHeader?: KeptHeaderFlags;
  /** The prefix (--proxy-path <prefix>), true (--proxy-path alone: ""), false (--no-proxy-path: null), undefined (keep stored). */
  proxyPath?: string | boolean;
  localDir?: string[];
  bootstrapHost?: string;
  bootstrapPort?: string;
  bootstrapUser?: string;
  bootstrapHostKey?: string[];
  bootstrapKey?: string[];
  /** Tri-state: true (--bootstrap-sudoers), false (--no-bootstrap-sudoers), undefined (keep stored). */
  bootstrapSudoers?: boolean;
  clearBootstrap?: boolean;
  acknowledgeInterpreter?: boolean;
  clear?: boolean;
  show?: boolean;
  token?: string;
  json?: boolean;
}

const EMPTY_POLICY: InjectionPolicy = {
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
};

type MergedPolicy = Omit<InjectionPolicy, "ssh_bootstrap"> & {
  ssh_bootstrap: Partial<SshBootstrapPolicy> | null;
};

function givenBootstrapFlags(options: AllowOptions): string[] {
  const flags: Array<[string, boolean]> = [
    ["--bootstrap-host", options.bootstrapHost !== undefined],
    ["--bootstrap-port", options.bootstrapPort !== undefined],
    ["--bootstrap-user", options.bootstrapUser !== undefined],
    ["--bootstrap-host-key", (options.bootstrapHostKey?.length ?? 0) > 0],
    ["--bootstrap-key", (options.bootstrapKey?.length ?? 0) > 0],
    ["--bootstrap-sudoers", options.bootstrapSudoers === true],
    ["--no-bootstrap-sudoers", options.bootstrapSudoers === false],
  ];
  return flags.filter(([, given]) => given).map(([flag]) => flag);
}

function mergeBootstrap(
  stored: SshBootstrapPolicy | null,
  options: AllowOptions,
): Partial<SshBootstrapPolicy> | null {
  if (options.clearBootstrap) return null;
  if (givenBootstrapFlags(options).length === 0) return stored;
  return {
    host: options.bootstrapHost ?? stored?.host,
    port: options.bootstrapPort === undefined ? stored?.port : Number(options.bootstrapPort),
    user: options.bootstrapUser ?? stored?.user,
    host_keys: options.bootstrapHostKey?.length ? options.bootstrapHostKey : stored?.host_keys,
    install_keys: options.bootstrapKey?.length ? options.bootstrapKey : stored?.install_keys,
    sudoers: options.bootstrapSudoers ?? stored?.sudoers,
  };
}

function mergeKeptHeaders(stored: string[], given: KeptHeaderFlags | undefined): string[] {
  if (given === undefined) return stored;
  return given.emptied ? [] : given.entries;
}

function mergeProxyPathPrefix(
  stored: string | null,
  given: string | boolean | undefined,
): string | null {
  if (given === undefined) return stored;
  if (given === false) return null;
  return given === true ? "" : given;
}

/**
 * Merge the provided flag groups into the current policy. Groups the caller
 * omits keep their stored values — so e.g. `--url` alone cannot silently reset
 * a `status_only` response mode back to `filtered`, or drop a stored
 * `network_isolation` or `fs_isolation` requirement. `--clear` starts from an
 * empty default policy instead of the stored one.
 *
 * `--recipient` is deliberately additive (unlike every other allowlist flag
 * here, which replaces wholesale): recipients are typically granted one at a
 * time, so a `--recipient` update merges with the stored list rather than
 * requiring the caller to restate every existing entry. `--clear` still
 * empties the list first, same as the other groups.
 */
export function mergePolicy(current: InjectionPolicy, options: AllowOptions): MergedPolicy {
  const base = options.clear ? EMPTY_POLICY : current;
  return {
    url_allowlist: options.url?.length ? options.url : base.url_allowlist,
    command_allowlist: options.command?.length ? options.command : base.command_allowlist,
    env_allowlist: options.env?.length ? options.env : base.env_allowlist,
    host_allowlist: options.host?.length ? options.host : base.host_allowlist,
    response_mode: (options.responseMode as ResponseMode | undefined) ?? base.response_mode,
    response_header_allowlist: options.responseHeader?.length
      ? options.responseHeader
      : base.response_header_allowlist,
    network_isolation: options.networkIsolation ?? base.network_isolation,
    fs_isolation: options.fsIsolation ?? base.fs_isolation,
    smtp_recipient_allowlist: options.recipient?.length
      ? Array.from(new Set([...base.smtp_recipient_allowlist, ...options.recipient]))
      : base.smtp_recipient_allowlist,
    imap_read_only: options.imapReadOnly ?? base.imap_read_only,
    strict_tree_exit: options.strictTreeExit ?? base.strict_tree_exit,
    proxy: options.proxy ?? base.proxy,
    ssh_agent_socket: options.sshAgentSocket ?? base.ssh_agent_socket,
    local_dirs: options.localDir?.length ? options.localDir : base.local_dirs,
    ssh_bootstrap: mergeBootstrap(base.ssh_bootstrap, options),
    render: base.render,
    kept_response_headers: mergeKeptHeaders(base.kept_response_headers, options.keepResponseHeader),
    proxy_path_prefix: mergeProxyPathPrefix(base.proxy_path_prefix, options.proxyPath),
    pq_key_exchange: options.pqKeyExchange ?? base.pq_key_exchange,
  };
}

/** The flag groups a call sets, `--clear` included: none (or `--show`) makes it a show. */
function countSetFlags(options: AllowOptions): number {
  return (
    (options.command?.length ?? 0) +
    (options.url?.length ?? 0) +
    (options.host?.length ?? 0) +
    (options.env?.length ?? 0) +
    (options.responseHeader?.length ?? 0) +
    (options.responseMode !== undefined ? 1 : 0) +
    (options.networkIsolation !== undefined ? 1 : 0) +
    (options.fsIsolation !== undefined ? 1 : 0) +
    (options.recipient?.length ?? 0) +
    (options.imapReadOnly !== undefined ? 1 : 0) +
    (options.strictTreeExit !== undefined ? 1 : 0) +
    (options.proxy !== undefined ? 1 : 0) +
    (options.sshAgentSocket !== undefined ? 1 : 0) +
    (options.pqKeyExchange !== undefined ? 1 : 0) +
    (options.keepResponseHeader !== undefined ? 1 : 0) +
    (options.proxyPath !== undefined ? 1 : 0) +
    (options.localDir?.length ?? 0) +
    (options.bootstrapHost !== undefined ? 1 : 0) +
    (options.bootstrapPort !== undefined ? 1 : 0) +
    (options.bootstrapUser !== undefined ? 1 : 0) +
    (options.bootstrapHostKey?.length ?? 0) +
    (options.bootstrapKey?.length ?? 0) +
    (options.bootstrapSudoers !== undefined ? 1 : 0) +
    (options.clearBootstrap ? 1 : 0) +
    (options.clear ? 1 : 0)
  );
}

function assertLocalDirs(dirs: string[] | undefined): void {
  for (const dir of dirs ?? []) {
    if (dir.trim() === "") throw VaultError.invalidInput("--local-dir: empty path");
    if (dir.startsWith("-")) throw VaultError.invalidInput("--local-dir: a flag, not a path");
  }
}

function refuseFlagValues(flag: string, values: string[] | undefined, noun: string): void {
  if (values?.some((value) => value.startsWith("-"))) {
    throw VaultError.invalidInput(`${flag}: a flag, not ${noun}`);
  }
}

function assertResponseHeaders(names: string[] | undefined): void {
  if (names?.some((name) => name.startsWith("-"))) {
    throw VaultError.invalidInput("--response-header: a flag, not a header name");
  }
}

function assertBootstrapFlags(options: AllowOptions): void {
  const given = givenBootstrapFlags(options);
  if (options.clearBootstrap && given.length > 0) {
    throw VaultError.invalidInput(`--clear-bootstrap conflicts with ${given.join(", ")}`);
  }
  const port =
    options.bootstrapPort === undefined
      ? undefined
      : parseIntOption(options.bootstrapPort, "bootstrap-port", MIN_PORT, MAX_PORT);
  const parts = sshBootstrapPolicySchema.partial().safeParse({
    host: options.bootstrapHost,
    port,
    user: options.bootstrapUser,
    host_keys: options.bootstrapHostKey?.length ? options.bootstrapHostKey : undefined,
    install_keys: options.bootstrapKey?.length ? options.bootstrapKey : undefined,
    sudoers: options.bootstrapSudoers,
  });
  if (!parts.success) {
    throw VaultError.schemaValidation(renderSchemaIssues(parts.error));
  }
}

/** A flag's value a shared schema refuses: each kind of issue once, under the flag's name, never the value. */
function flagSchemaRefusal(
  flag: string,
  error: Parameters<typeof renderSchemaIssues>[0],
): VaultError {
  const issues = error.issues.filter(
    (issue, index, all) => all.findIndex((other) => other.code === issue.code) === index,
  );
  return VaultError.schemaValidation(
    renderSchemaIssues({ issues: issues.map((issue) => ({ ...issue, path: [flag] })) }),
  );
}

function assertProxyFieldFlags(options: AllowOptions): void {
  const kept = options.keepResponseHeader;
  if (kept?.entries.some((entry) => entry.startsWith("-"))) {
    throw VaultError.invalidInput("--keep-response-header: a flag, not an entry");
  }
  if (kept !== undefined && kept.emptied && kept.entries.length > 0) {
    throw VaultError.invalidInput(
      "--no-keep-response-header conflicts with --keep-response-header",
    );
  }
  if (kept !== undefined && kept.entries.length > 0) {
    const parsed = keptResponseHeadersSchema.safeParse(kept.entries);
    if (!parsed.success) throw flagSchemaRefusal("--keep-response-header", parsed.error);
  }
  if (typeof options.proxyPath === "string") {
    const parsed = proxyPathPrefixSchema.safeParse(options.proxyPath);
    if (!parsed.success) throw flagSchemaRefusal("--proxy-path", parsed.error);
  }
}

/** The merged policy through the input schema; a refusal is `SCHEMA_VALIDATION_ERROR`. */
function parseMergedPolicy(current: InjectionPolicy, options: AllowOptions): InjectionPolicy {
  const parsed = injectionPolicyInputSchema.safeParse(mergePolicy(current, options));
  if (!parsed.success) {
    throw VaultError.schemaValidation(renderSchemaIssues(parsed.error));
  }
  return parsed.data;
}

/** The opt-in alone brokers nothing: the URL allowlist is deny-by-default. */
function noteProxyWithoutUrl(handle: string, options: AllowOptions, policy: InjectionPolicy): void {
  if (options.proxy === true && policy.url_allowlist.length === 0) {
    console.error(
      `Note: ${handle} is open to the egress proxy but allowlists no URL — the proxy brokers it to no origin until --url <pattern> adds one.`,
    );
  }
}

/** A path position alone brokers nothing: the engine asks the `proxy` opt-in before it. */
function notePathPositionWithoutProxy(handle: string, policy: InjectionPolicy): void {
  if (policy.proxy_path_prefix !== null && !policy.proxy) {
    console.error(
      `Note: ${handle} names a path position but is not open to the egress proxy — the proxy brokers it nowhere until --proxy opts it in.`,
    );
  }
}

/**
 * The opt-in alone signs nothing: the agent socket signs for a host only when the secret pins its
 * host key (`secret connection --known-host`) and allowlists it (`--host`).
 */
function noteSshAgentSocketWithoutHost(
  handle: string,
  options: AllowOptions,
  policy: InjectionPolicy,
  connection: ConnectionConfig | undefined,
): void {
  if (options.sshAgentSocket !== true) return;
  if (policy.host_allowlist.length === 0) {
    console.error(
      `Note: ${handle} is open to the ssh-agent socket but allowlists no host — the socket signs with it for no host until --host <pattern> adds one.`,
    );
  }
  if ((connection?.ssh?.known_hosts.length ?? 0) === 0) {
    console.error(
      `Note: ${handle} is open to the ssh-agent socket but pins no host key — the socket signs with it for no host until secret connection ${handle} --known-host <line> pins one.`,
    );
  }
}

export function registerSecretAllowCommand(secret: Command): void {
  secret
    .command("allow <handle>")
    .description(
      "Set or show a secret's injection policy (URL/host/command allowlists, HTTP response mode); omitted flags keep their stored values",
    )
    .option(
      "--command <name>",
      "Allowlisted command for process execution (repeatable)",
      collect,
      [],
    )
    .option(
      "--url <pattern>",
      "Allowlisted URL pattern for HTTP injection (repeatable)",
      collect,
      [],
    )
    .option(
      "--host <pattern>",
      "Allowlisted host (ssh, sftp, git over SSH), docker registry as the image names it (port included) or host:port (database, smtp, imap; a bare host admits the context's default port alone) (repeatable)",
      collect,
      [],
    )
    .option("--env <name>", "Env var passed through to spawned processes (repeatable)", collect, [])
    .option(
      "--response-mode <mode>",
      "HTTP response mode: full | filtered | status_only (default filtered)",
    )
    .option(
      "--response-header <name>",
      "Header still returned under status_only (repeatable)",
      collect,
      [],
    )
    .option(
      "--network-isolation",
      "Require every child process spawned with this secret, stdio MCP downstream servers included, to run without network access (Linux: unshare user+net namespaces, or bwrap behind it; macOS: sandbox-exec deny-network; Windows: unsupported, uses are refused fail-closed)",
    )
    .option("--no-network-isolation", "Remove a stored network-isolation requirement")
    .option(
      "--fs-isolation",
      "Demand write-denying filesystem isolation for every process-mediated spawn and stdio MCP downstream (Linux: setpriv Landlock, util-linux >= 2.40, or bwrap's read-only root bind behind it; macOS: sandbox-exec; Windows: unsupported, uses are refused fail-closed)",
    )
    .option("--no-fs-isolation", "Remove a stored filesystem-isolation requirement")
    .option(
      "--recipient <pattern>",
      "Allowlisted SMTP recipient pattern to add (repeatable, additive — merges with the stored list)",
      collect,
      [],
    )
    .option(
      "--imap-read-only",
      "Refuse mutating IMAP operations (store/move/copy/expunge) for this secret",
    )
    .option("--no-imap-read-only", "Remove a stored IMAP read-only requirement")
    .option(
      "--strict-tree-exit",
      "Require that nothing a process-mediated child started outlives the call (process/git/ssh/sftp/docker and stdio MCP downstreams): Windows runs the child inside the vault's kill-on-close job in strict mode and refuses the use fail-closed where the wrapper is unavailable; POSIX kills the child's process group after it exits, which a descendant that called setsid and what sudo, doas or su runs under another account escape",
    )
    .option("--no-strict-tree-exit", "Remove a stored strict-tree-exit requirement")
    .option(
      "--proxy",
      "Allow the egress credential proxy (server start --proxy) to broker this secret: a request carrying its placeholder (harpoc:<name> or harpoc://<project>/<name>) is sent to an origin the --url allowlist admits, with the real value swapped in",
    )
    .option("--no-proxy", "Remove a stored egress-proxy opt-in")
    .option(
      "--keep-response-header <entry>",
      "A response header the egress proxy keeps from this secret's brokered answers: a header name, or a name's beginning followed by * (repeatable, replaces the stored list; set-cookie, authorization, location, every proxy-* and the other headers never kept are refused)",
      collectKept,
    )
    .option(
      "--no-keep-response-header",
      "Remove every stored kept response header (refused beside --keep-response-header)",
      emptyKept,
    )
    .option(
      "--proxy-path [prefix]",
      "Let the egress proxy write this secret into a URL path segment that reads <prefix>harpoc:<name> (bot for Telegram) and in no other position; without a prefix the segment is the placeholder alone",
    )
    .option("--no-proxy-path", "Remove a stored path-position opt-in")
    .option(
      "--ssh-agent-socket",
      "Allow the ssh-agent socket (server start --ssh-agent) to sign with this secret's SSH key for a consumer granted use, for a host that secret connection --known-host pins and the --host allowlist admits (session-bind@openssh.com)",
    )
    .option("--no-ssh-agent-socket", "Remove a stored ssh-agent-socket opt-in")
    .option(
      "--pq-key-exchange",
      "Require a post-quantum (hybrid) key exchange at every connection the vault itself opens to a target for this secret (TLS 1.3 with an ML-KEM hybrid group, ssh with an ML-KEM hybrid exchange, from OpenSSH 9.9 on); a use that cannot have one is refused (cannot stand beside --ssh-agent-socket)",
    )
    .option("--no-pq-key-exchange", "Remove a stored post-quantum key-exchange requirement")
    .option(
      "--local-dir <dir>",
      "Absolute local directory in which this secret's sftp transfers and mail attachments may read and write files (repeatable)",
      collect,
      [],
    )
    .option(
      "--bootstrap-host <host>",
      "SSH bootstrap: the host the stored password may be sent to — a name, or an IPv4 address in plain dotted form; the agent's action must name it alike",
    )
    .option("--bootstrap-port <port>", "SSH bootstrap: the host's port (default 22)")
    .option("--bootstrap-user <user>", "SSH bootstrap: the account the stored password belongs to")
    .option(
      "--bootstrap-host-key <line>",
      "SSH bootstrap: a public key of the host as '<type> <base64>', read at the host's console from /etc/ssh/ssh_host_*_key.pub without its comment (repeatable, replaces the stored list)",
      collect,
      [],
    )
    .option(
      "--bootstrap-key <line>",
      "SSH bootstrap: a public key the bootstrap may install, '<type> <base64>' without options or comment (repeatable, replaces the stored list)",
      collect,
      [],
    )
    .option(
      "--bootstrap-sudoers",
      "SSH bootstrap: allow the bootstrap to install the rule '#<uid> ALL=(ALL:ALL) NOPASSWD: ALL' for the account",
    )
    .option("--no-bootstrap-sudoers", "Remove a stored sudoers opt-in of the bootstrap block")
    .option("--clear-bootstrap", "Remove the stored ssh bootstrap block")
    .option(
      "--acknowledge-interpreter",
      "Explicitly acknowledge allowlisting a known interpreter (sh, bash, python, node, ...) or exec wrapper (sudo, xargs, find, tar, ...) — collapses the capability ladder for this secret; refused and audited otherwise",
    )
    .option("--clear", "Reset the whole policy to defaults before applying the other flags")
    .option("--show", "Show the current policy instead of setting it")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .option("--json", "Output as JSON")
    .action(async (handle: string, options: AllowOptions, cmd: Command) => {
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        assertLocalDirs(options.localDir);
        refuseFlagValues("--command", options.command, "a command");
        refuseFlagValues("--url", options.url, "a URL pattern");
        refuseFlagValues("--host", options.host, "a host");
        assertResponseHeaders(options.responseHeader);
        assertBootstrapFlags(options);
        assertProxyFieldFlags(options);
        const rest = restModeOf(cmd);
        if (rest) {
          await runRestMode(rest, async (client) => {
            const setCount = countSetFlags(options);
            if (options.show || setCount === 0) {
              printJson(await client.getInjectionPolicy(handle));
              return;
            }
            const current = readablePolicy(await client.getInjectionPolicy(handle));
            const connection =
              options.sshAgentSocket === true
                ? await client.getConnectionConfig(handle)
                : undefined;
            const merged = parseMergedPolicy(current, options);
            await client.setInjectionPolicy(handle, merged, {
              acknowledge_interpreters: options.acknowledgeInterpreter === true,
            });
            noteProxyWithoutUrl(handle, options, merged);
            notePathPositionWithoutProxy(handle, merged);
            noteSshAgentSocketWithoutHost(handle, options, merged, connection);
            printSuccess(`Injection policy updated (${handle})`);
          });
          return;
        }
        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const setCount = countSetFlags(options);

          const tokenValue = options.token ?? process.env.HARPOC_TOKEN;

          if (options.show || setCount === 0) {
            const resolved = resolveTokenCallerForHandle(
              engine,
              "read",
              handle,
              tokenValue,
              "secret allow",
            );
            const policy = await engine.getInjectionPolicy(handle, resolved?.caller);
            printJson(policy);
            return;
          }

          const resolved = resolveTokenCallerForHandle(
            engine,
            "admin",
            handle,
            tokenValue,
            "secret allow",
          );
          // The merge read is attributed like the write it feeds: `admin`
          // satisfies the `read` gate this call runs, so nothing a caller
          // could not already reach is read and the row names the principal.
          const current = await engine.getInjectionPolicy(handle, resolved?.caller);
          // The pin the opt-in's note reads rides the same `read` gate and caller, before the
          // write: a refusal leaves the policy untouched.
          const connection =
            options.sshAgentSocket === true
              ? await engine.getConnectionConfig(handle, resolved?.caller)
              : undefined;
          const merged = parseMergedPolicy(current, options);

          await engine.setInjectionPolicy(
            handle,
            merged,
            { acknowledge_interpreters: options.acknowledgeInterpreter === true },
            resolved?.caller,
          );
          noteProxyWithoutUrl(handle, options, merged);
          notePathPositionWithoutProxy(handle, merged);
          noteSshAgentSocketWithoutHost(handle, options, merged, connection);
          printSuccess(`Injection policy updated (${handle})`);
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, options.json);
      }
    });
}
