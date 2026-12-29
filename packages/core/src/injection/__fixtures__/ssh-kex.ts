import type { execFile, ExecFileOptions } from "node:child_process";
import type { Mock } from "vitest";
import { connectAgent, requestIdentities } from "./agent-client.js";

export const PQ_KEX = "mlkem768x25519-sha256";
export const KEX_OPTION = ["-o", `KexAlgorithms=${PQ_KEX}`];

export const CLASSICAL_LIST = [
  "ecdh-sha2-nistp256",
  "curve25519-sha256",
  "curve25519-sha256@libssh.org",
];
export const PQ_LIST = [...CLASSICAL_LIST, "sntrup761x25519-sha512", PQ_KEX];

// The two refusals of OpenSSH 10.6p2, 10.0p2 and 9.5p2 at the default log level, byte for byte, exit 255.
export const SERVER_OFFER = "curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com";
export const KEX_NOT_AGREED = `Unable to negotiate with 127.0.0.1 port 2201: no matching key exchange method found. Their offer: ${SERVER_OFFER}\r\n`;
export const KEX_NAME_UNKNOWN = `Unsupported KEX algorithm "${PQ_KEX}"\r\ncommand-line line 0: Bad SSH2 KexAlgorithms '${PQ_KEX}'.\r\n`;

type Answer = (error: Error | null, stdout: string, stderr: string) => void;

/** In place of `execFile`: a client whose `ssh -Q` prints `list`, one name a line, or fails where it is `null`. */
export function answerSshList(list: readonly string[] | null): typeof execFile {
  const run = (_file: string, _args: string[], _options: object, answer: Answer): void => {
    if (list === null) answer(new Error("exit 255"), "", "");
    else answer(null, list.map((name) => `${name}\n`).join(""), "");
  };
  return run as unknown as typeof execFile;
}

/** Each `ssh -Q` the mocked `execFile` was called for, its environment by the names alone: a red prints them. */
export function sshListCalls(mock: Mock) {
  return mock.mock.calls.map((call) => {
    const [file, args, options] = call as [string, string[], ExecFileOptions];
    return {
      file,
      args,
      env: Object.keys(options.env ?? {}).sort(),
      shell: options.shell,
      timeout: options.timeout,
    };
  });
}

/** What ssh does once a key exchange is agreed: it asks the agent for its identities. */
export async function askAgent(authSock: string): Promise<void> {
  const client = await connectAgent(authSock);
  await requestIdentities(client);
  client.close();
}
