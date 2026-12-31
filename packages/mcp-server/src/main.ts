import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import {
  assertBindAllowed,
  failureText,
  VAULT_DB_NAME,
  VAULT_DIR_NAME,
  SESSION_FILE_NAME,
} from "@harpoc/shared";
import type { ServerStopTrigger, ServerTransport, VaultError } from "@harpoc/shared";
import { createBridgeServer, restClientFromTokenFile } from "./bridge.js";
import {
  DEFAULT_MCP_HTTP_PORT,
  LAUNCH_OPTIONS,
  parseAllowedHostsOption,
  parseAllowTokenlessOption,
  parseHttpPortOption,
  parsePqKeyExchangeOption,
  parseTokenFileOption,
  parseUrlOption,
  parseVaultDirOption,
  readLaunchTokenFile,
  refuseUntakenArgument,
} from "./cli-options.js";
import { loadCodeOf } from "./load-code.js";
import { installSignalLatch } from "./signal-latch.js";
import type { SignalLatch } from "./signal-latch.js";

// The program of the `harpoc-mcp` binary only, loaded by its stub, `index.ts` —
// the library entry is `lib.ts`. Nothing on this static graph loads the engine:
// `--url` runs without it.

function resolveVaultDir(vaultDirOption?: string): string {
  if (vaultDirOption !== undefined) return vaultDirOption;
  const cwdVault = join(process.cwd(), VAULT_DIR_NAME);
  if (existsSync(cwdVault)) return cwdVault;
  return join(homedir(), VAULT_DIR_NAME);
}

const settle = (step: () => unknown): Promise<unknown> =>
  Promise.resolve()
    .then(step)
    .catch(() => undefined);

const START_FAILED = "the start failed unexpectedly";

/** At the engine's load alone: past it, such a code tells of no program that did not load. */
function endUnloaded(err: unknown): never {
  const code = loadCodeOf(err);
  if (code === undefined) throw err;
  process.stderr.write(`Fatal: ${START_FAILED} (${code})\n`);
  process.exit(1);
}

async function main(): Promise<void> {
  // First, before argv: a stop that lands anywhere in the start-up meets a
  // handler, never the signal's default disposition.
  const latch = installSignalLatch();
  const { values, tokens } = parseArgs({
    args: process.argv.slice(2),
    options: LAUNCH_OPTIONS,
    strict: false,
    tokens: true,
  });

  // `--token` is declared only to be refused, ahead of every other argument:
  // its refusal says where the launch token goes instead.
  if (values.token !== undefined) {
    process.stderr.write(
      "Error: --token was removed: pass the launch token via the HARPOC_TOKEN environment variable or --token-file <path> — command-line arguments are visible to other local processes.\n",
    );
    process.exit(1);
  }

  const untaken = refuseUntakenArgument(tokens);
  if (untaken !== undefined) {
    process.stderr.write(untaken);
    process.exit(1);
  }

  const tokenFileOption = parseTokenFileOption(values["token-file"]);
  if (!tokenFileOption.ok) {
    process.stderr.write(tokenFileOption.message);
    process.exit(1);
  }
  const tokenFile = tokenFileOption.value;

  const allowTokenlessOption = parseAllowTokenlessOption(values["allow-tokenless"]);
  if (!allowTokenlessOption.ok) {
    process.stderr.write(allowTokenlessOption.message);
    process.exit(1);
  }
  const allowTokenless = allowTokenlessOption.value;

  const vaultDirOption = parseVaultDirOption(values["vault-dir"]);
  if (!vaultDirOption.ok) {
    process.stderr.write(vaultDirOption.message);
    process.exit(1);
  }

  // `--url` is the REST bridge: stdio in, REST out, no engine — so the
  // flags that reach for a vault, a listener or the waiver are refused here.
  const urlOption = parseUrlOption(values.url);
  if (!urlOption.ok) {
    process.stderr.write(urlOption.message);
    process.exit(1);
  }
  const url = urlOption.value;
  const pqKeyExchangeOption = parsePqKeyExchangeOption(values["pq-key-exchange"], url);
  if (!pqKeyExchangeOption.ok) {
    process.stderr.write(pqKeyExchangeOption.message);
    process.exit(1);
  }
  if (url !== undefined && values.http) {
    process.stderr.write(
      "Error: --url is not supported with --http. The bridge serves stdio only; the Streamable HTTP listener runs in the vault's own process.\n",
    );
    process.exit(1);
  }
  if (url !== undefined && vaultDirOption.value !== undefined) {
    process.stderr.write(
      "Error: --url conflicts with --vault-dir. The bridge opens no vault; the REST server at --url holds it.\n",
    );
    process.exit(1);
  }
  if (url !== undefined && allowTokenless) {
    process.stderr.write(
      "Error: --allow-tokenless is not supported with --url. The bridge holds no engine; the REST server verifies the token on every request.\n",
    );
    process.exit(1);
  }

  if (values.http && tokenFile !== undefined) {
    process.stderr.write(
      "Error: --token-file is not supported with --http. HTTP clients authenticate per request via Authorization: Bearer.\n",
    );
    process.exit(1);
  }

  if (values.http && allowTokenless) {
    process.stderr.write(
      "Error: --allow-tokenless is not supported with --http. The Streamable HTTP transport has no tokenless mode.\n",
    );
    process.exit(1);
  }

  if (allowTokenless && (tokenFile !== undefined || process.env.HARPOC_TOKEN)) {
    process.stderr.write(
      "Error: --allow-tokenless conflicts with a launch token (--token-file / HARPOC_TOKEN). Provide one or the other.\n",
    );
    process.exit(1);
  }

  const parsedPort = parseHttpPortOption(values.port as string | undefined);
  if (values.http && !parsedPort.ok) {
    process.stderr.write(parsedPort.message);
    process.exit(1);
  }
  const port = parsedPort.ok ? parsedPort.port : DEFAULT_MCP_HTTP_PORT;

  const parsedHosts = parseAllowedHostsOption(values["allowed-host"]);
  if (!parsedHosts.ok) {
    process.stderr.write(parsedHosts.message);
    process.exit(1);
  }
  if (!values.http && parsedHosts.hosts.length > 0) {
    process.stderr.write("Error: --allowed-host requires --http.\n");
    process.exit(1);
  }
  const host = (values.host as string | undefined) ?? "127.0.0.1";
  // Refused here, before the vault opens, for the same reason as the port:
  // a misconfigured listener must not cost a session.
  if (values.http) {
    try {
      assertBindAllowed(host, parsedHosts.hosts);
    } catch (err) {
      process.stderr.write(`Error: ${failureText(err, "the bind check failed unexpectedly")}\n`);
      process.exit(1);
    }
  }

  if (url !== undefined && tokenFile === undefined) {
    process.stderr.write(
      "Error: --url requires --token-file <path>. The REST server verifies that token on every request.\n",
    );
    process.exit(1);
  }

  // Read before any vault is opened, like the port refusal: a bad file never
  // touches the session.
  let fileToken: string | undefined;
  if (tokenFile !== undefined) {
    const read = readLaunchTokenFile(tokenFile);
    if (!read.ok) {
      process.stderr.write(read.message);
      process.exit(1);
    }
    fileToken = read.token;
  }

  if (url !== undefined && tokenFile !== undefined) {
    await serveBridge(url, tokenFile, pqKeyExchangeOption.value, latch);
    return;
  }

  const vaultDir = resolveVaultDir(vaultDirOption.value);
  const dbPath = join(vaultDir, VAULT_DB_NAME);
  const sessionPath = join(vaultDir, SESSION_FILE_NAME);

  // The engine path's modules load here, past every refusal — never on the
  // bridge path, whose process must not resolve `@harpoc/core`.
  const [{ VaultEngine }, { startMcpHttpServer }, { createStdioServerFactory }] = await Promise.all(
    [import("@harpoc/core"), import("./http.js"), import("./server.js")],
  ).catch(endUnloaded);

  // stdout is the transport; a session-file or job-wrapper warning goes where the banner goes.
  const engine = new VaultEngine({
    dbPath,
    sessionPath,
    onSessionFilePermissionRepairFailure: (error) => {
      process.stderr.write(`Warning: ${error.message}\n`);
    },
    onJobWrapperUnavailable: (reason) => {
      process.stderr.write(
        `Warning: the Windows job wrapper is unavailable (${reason}); spawns run on the taskkill tier and strict_tree_exit secrets refuse\n`,
      );
    },
  });
  if (values.http) engine.declareDaemon({ protectedDirs: [], protectedFiles: [] });

  const loaded = await engine.loadSession();
  if (!loaded) await engine.eraseExpiredSession();

  // A stop that arrived while the session loaded: nothing has started and
  // nothing is recorded, so the start is skipped rather than begun, locked or not.
  if (latch.pending() !== null) {
    await settle(() => engine.destroy());
    process.exit(0);
  }

  if (!loaded) {
    process.stderr.write("Error: Vault is locked. Run `harpoc unlock` first.\n");
    process.exit(1);
  }

  const startedAt = Date.now();
  const tokenless = allowTokenless;
  let close: () => Promise<void>;
  // `harpoc-mcp` serves two of the three transports; `rest` is the CLI's.
  // The narrowing is deliberate — the union is shared, the subset
  // is local.
  let transport: Extract<ServerTransport, "stdio" | "http">;
  let boundPort: number | undefined;
  let banner: string;
  let shuttingDown = false;

  // The stop row mirrors the start row. A sealed vault cannot take
  // it, and a stop that cannot be recorded must not block the stop.
  const shutdown = async (trigger: ServerStopTrigger, code = 0): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      engine.auditServerStop({
        transport,
        tokenless,
        ...(boundPort !== undefined ? { port: boundPort } : {}),
        uptimeMs: Date.now() - startedAt,
        trigger,
      });
    } catch {
      // Best-effort on the sealed path.
    }
    await settle(() => close());
    await settle(() => engine.destroy());
    process.exit(code);
  };

  const failStop = (err: VaultError): void => {
    if (shuttingDown) return;
    process.stderr.write(`Fatal: ${err.message}\n`);
    void shutdown("listener_failed", 1);
  };

  if (values.http) {
    const httpServer = await startMcpHttpServer({
      engine,
      port,
      host,
      allowedHosts: parsedHosts.hosts,
      onListenerError: failStop,
    });
    close = httpServer.close;
    transport = "http";
    boundPort = httpServer.port;
    banner = `Harpoc MCP server listening on http://${host}:${httpServer.port}${httpServer.endpoint} (Streamable HTTP)\n`;
  } else {
    // The launch token arrives through --token-file or the ambient
    // HARPOC_TOKEN (the file wins) — never argv. It is only read for
    // stdio — a profile-set variable must not affect --http, which
    // authenticates per request.
    const factory = createStdioServerFactory({
      engine,
      launchToken: fileToken ?? (process.env.HARPOC_TOKEN || undefined),
      allowTokenless,
      enableTtyPrompt: true,
    });
    const stdio = serveStdio(factory, {
      onerror: (error) =>
        process.stderr.write(
          `[harpoc] MCP stdio error: ${failureText(error, "unexpected failure")}\n`,
        ),
    });
    close = () => stdio.close();
    transport = "stdio";
    // The SDK transport listens for data and error only: an MCP host that
    // hangs up (stdin EOF) closes nothing. That hang-up is this server's
    // graceful stop.
    process.stdin.once("end", () => void shutdown("transport_closed"));
    banner = "Harpoc MCP server running on stdio\n";
  }

  // Armed after the transport is up and its start row written: a stop that
  // arrived during the setup runs the normal shutdown now, so the start row
  // pairs with its stop row. The banner is the readiness signal a launcher
  // keys on (the integration twin sends SIGTERM the moment it appears), so it
  // follows the arming — written first, a stop sent on seeing it could still
  // meet SIGTERM's default disposition, the race the Linux CI leg caught at
  // 0100d3e — and is not written at all for a server already stopping.
  latch.arm((trigger) => void shutdown(trigger));
  if (shuttingDown) return;
  process.stderr.write(banner);
}

/**
 * `harpoc-mcp --url <base> --token-file <path>`: the stdio transport in
 * front of the REST server, holding no engine and no session — so it writes
 * no `server.start` row; the REST server's own rows record every request it
 * forwards. The stop is the stdio server's: stdin EOF or a stop signal, then
 * exit 0; the banner follows the arming, as above.
 */
async function serveBridge(
  url: URL,
  tokenFile: string,
  pqKeyExchange: boolean,
  latch: SignalLatch,
): Promise<void> {
  const baseUrl = `${url.origin}${url.pathname}`.replace(/\/+$/, "");
  const client = restClientFromTokenFile(baseUrl, tokenFile, { pqKeyExchange });
  const bridge = serveStdio(() => createBridgeServer({ client, baseUrl }), {
    onerror: (error) =>
      process.stderr.write(
        `[harpoc] MCP stdio error: ${failureText(error, "unexpected failure")}\n`,
      ),
  });
  let stopping = false;
  const stop = async (): Promise<void> => {
    if (stopping) return;
    stopping = true;
    await settle(() => bridge.close());
    process.exit(0);
  };
  process.stdin.once("end", () => void stop());
  latch.arm(() => void stop());
  if (stopping) return;
  process.stderr.write(`Harpoc MCP bridge → ${baseUrl} (stdio)\n`);
}

export function run(): void {
  const lastResort = (err: unknown): void => {
    process.stderr.write(`Fatal: ${failureText(err, "the process failed unexpectedly")}\n`);
    process.exit(1);
  };
  process.on("unhandledRejection", lastResort);
  process.on("uncaughtException", lastResort);
  main().catch((err: unknown) => {
    process.stderr.write(`Fatal: ${failureText(err, START_FAILED)}\n`);
    process.exit(1);
  });
}
