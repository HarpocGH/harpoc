import type { ConnectionConfig, McpServerConfig, UseSecretAction } from "@harpoc/shared";
import { McpTransport, VaultError, echoField, vaultText } from "@harpoc/shared";
import { assertNever } from "../assert-never.js";
import { detectTransport } from "./git-injector.js";
import { pqTlsOptions } from "./pq-tls.js";

export interface PqStoredConfig {
  mcp?: McpServerConfig;
  connection?: ConnectionConfig;
}

/** The stored configuration a context's arm of `keyExchangeOf` reads, for the caller to load. */
export const PQ_JUDGED_CONFIG: Record<UseSecretAction["type"], keyof PqStoredConfig | null> = {
  http: null,
  process: null,
  mcp: "mcp",
  database: "connection",
  ssh: null,
  git: null,
  smtp: "connection",
  imap: "connection",
  websocket: null,
  sftp: null,
  docker_registry: null,
};

/**
 * Who agrees a use's key: the vault's own TLS client, an ssh client the vault drives, or nothing
 * the requirement can reach. `undefined` is what cannot be read or names a scheme the context does
 * not take: its own code refuses that before it spawns or dials, in words this must not replace.
 */
type KeyExchange = "tls" | "ssh" | "none" | undefined;

/** Read by the parser of the code that dials, so that no URL has one scheme here and another there. */
function exchangeOfUrl(url: unknown, secure: string, insecure: string): KeyExchange {
  if (!URL.canParse(url as string)) return undefined;
  const { protocol } = new URL(url as string);
  if (protocol === secure) return "tls";
  return protocol === insecure ? "none" : undefined;
}

function keyExchangeOf(action: UseSecretAction, stored: PqStoredConfig): KeyExchange {
  switch (action.type) {
    case "process":
    case "docker_registry":
      return "none";
    case "git": {
      const repository: unknown = action.repository;
      if (typeof repository !== "string") return undefined;
      const transport = detectTransport(repository);
      if (transport === null) return undefined;
      return transport === "ssh" ? "ssh" : "none";
    }
    case "ssh":
    case "sftp":
      return "ssh";
    case "mcp":
      if (stored.mcp === undefined) return undefined;
      return stored.mcp.transport === McpTransport.HTTP
        ? exchangeOfUrl(stored.mcp.url, "https:", "http:")
        : "none";
    case "http":
      return exchangeOfUrl(action.url, "https:", "http:");
    case "websocket":
      return exchangeOfUrl(action.url, "wss:", "ws:");
    case "database":
      return stored.connection?.database?.tls_mode === "disable" ? "none" : "tls";
    case "smtp":
    case "imap":
      return stored.connection?.mail?.tls === false ? "none" : "tls";
    default:
      return assertNever(action, vaultText`action type`, echoField(action, "type"));
  }
}

export function assertPqKeyExchange(action: UseSecretAction, stored: PqStoredConfig): void {
  const exchange = keyExchangeOf(action, stored);
  if (exchange === "none") throw VaultError.pqKeyExchangeRequired("context");
  if (exchange === "tls") pqTlsOptions();
}
