import type { DatabaseEngine, VaultText } from "@harpoc/shared";
import {
  DEFAULT_SMTP_STARTTLS_PORT,
  DEFAULT_SMTP_TLS_PORT,
  VaultError,
  echoField,
  num,
  vaultText,
} from "@harpoc/shared";
import type { HostPortTarget } from "./allowlist.js";

export { DEFAULT_IMAP_PORT } from "@harpoc/shared";

/** Each engine's TCP port: the one dialled where the action names none, and the one a bare `host_allowlist` entry admits. */
export const DEFAULT_DB_PORTS: Record<DatabaseEngine, number> = {
  postgresql: 5432,
  mysql: 3306,
  redis: 6379,
  mongodb: 27017,
};

/** SMTP's TCP port by the `security` `smtpSecurityOf` reads, dialled and admitted as an engine's is: 465 for `tls`, else 587 (STARTTLS). */
export function smtpDefaultPort(security: unknown): number {
  return security === "tls" ? DEFAULT_SMTP_TLS_PORT : DEFAULT_SMTP_STARTTLS_PORT;
}

export const PORT_REFUSED = vaultText`port must be an integer from 1 to 65535`;

/** True for an integer from 1 to 65535. */
export function isPortNumber(port: unknown): port is number {
  return Number.isInteger(port) && (port as number) >= 1 && (port as number) <= 65_535;
}

/** `PORT_REFUSED` for a `port` that is sent — neither absent nor `null` — and no integer from 1 to 65535. */
export function sentPortRefusal(port: unknown): VaultText | undefined {
  return port === undefined || port === null || isPortNumber(port) ? undefined : PORT_REFUSED;
}

/** Split `host` (which may embed `:port`) and an optional explicit port; the context's `defaultPort` stands beside the split for the allowlist. */
export function splitHostPort(
  hostField: string,
  portField: number | undefined,
  defaultPort: number,
  refuse: (message: VaultText) => VaultError,
): HostPortTarget & { embedsPort: boolean } {
  if (
    hostField.includes("[") ||
    hostField.includes("]") ||
    hostField.indexOf(":") !== hostField.lastIndexOf(":")
  ) {
    throw refuse(vaultText`host must be a hostname or an IPv4 address, with an optional :<port>`);
  }
  const m = /^(.*):(\d+)$/.exec(hostField);
  if (m && m[1] !== undefined && m[2] !== undefined) {
    const embedded = parseInt(m[2], 10);
    if (embedded < 1 || embedded > 65_535) {
      throw refuse(vaultText`embedded port out of range (1-65535)`);
    }
    return { host: m[1], port: portField ?? embedded, defaultPort, embedsPort: true };
  }
  return { host: hostField, port: portField ?? defaultPort, defaultPort, embedsPort: false };
}

/** The port a row names, the one `splitHostPort` hands the dial; nothing where `host` is no string the split takes or a sent `port` fails `sentPortRefusal`. Never throws. */
export function targetPort(
  hostField: unknown,
  portField: unknown,
  defaultPort: number,
): number | undefined {
  if (typeof hostField !== "string" || sentPortRefusal(portField) !== undefined) return undefined;
  try {
    return splitHostPort(
      hostField,
      portField as number | undefined,
      defaultPort,
      VaultError.invalidInput,
    ).port;
  } catch {
    return undefined;
  }
}

/** The target as the action named it: the host field as sent, and the port unless the field embeds one and the action sent none. */
export function targetText(
  action: { readonly host: string; readonly port?: number },
  embedsPort: boolean,
  port: number,
): VaultText {
  const sent: unknown = action.port;
  const host = echoField(action, "host");
  if (embedsPort && (sent === undefined || sent === null)) return vaultText`${host}`;
  return vaultText`${host}:${typeof sent === "string" ? echoField(action, "port") : num(port)}`;
}
