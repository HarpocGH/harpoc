import type { VaultError, VaultText } from "@harpoc/shared";
import { echoField, num, vaultText } from "@harpoc/shared";

/** Split `host` (which may embed `:port`) and an optional explicit port. */
export function splitHostPort(
  hostField: string,
  portField: number | undefined,
  fallback: number,
  refuse: (message: VaultText) => VaultError,
): { host: string; port: number; embedsPort: boolean } {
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
    return { host: m[1], port: portField ?? embedded, embedsPort: true };
  }
  return { host: hostField, port: portField ?? fallback, embedsPort: false };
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
