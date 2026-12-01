import { delimiter, join } from "node:path";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { system32Path } from "../../win32-paths.js";
import { controlledPathDirs, resolveExecutable } from "../allowlist.js";
import { assertNativeWin32SshClient } from "../ssh-common.js";

/** The ssh-family client the product would accept on this host, or null — an MSYS/Cygwin build reads as absent so its suites skip rather than red. */
export function resolveNativeSshClient(command: "ssh" | "sftp"): string | null {
  const resolved = resolveExecutable(command, controlledPathDirs());
  if (resolved === null) return null;
  try {
    assertNativeWin32SshClient(resolved);
  } catch (err) {
    if (err instanceof VaultError && err.code === ErrorCode.SSH_CLIENT_UNSUPPORTED) return null;
    throw err;
  }
  return resolved;
}

export function preferNativeSsh(): void {
  if (process.platform === "win32") {
    const nativeSshDir = system32Path("OpenSSH");
    process.env.PATH = [
      nativeSshDir,
      ...controlledPathDirs().filter((d) => d.toLowerCase() !== nativeSshDir.toLowerCase()),
    ].join(delimiter);
  }
}

export function nativeSsh(): string | null {
  preferNativeSsh();
  return process.platform === "win32"
    ? (resolveExecutable(
        join(process.env.SystemRoot ?? "C:\\Windows", "System32", "OpenSSH", "ssh.exe"),
        [],
      ) ?? resolveNativeSshClient("ssh"))
    : resolveNativeSshClient("ssh");
}
