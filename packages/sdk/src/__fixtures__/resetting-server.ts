import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";

/**
 * The server's deadline, and the limit of a row that uses it, so that the server never ends under a
 * row still in its time. A loaded CI runner needs over 25 s. Not to be raised: on crowded processors
 * a row of an estimated 78 s meets the client's own connect bound (`REST_CONNECT_TIMEOUT_MS`), which
 * reads as unreachable.
 */
export const RESETTING_SERVER_LIMIT_MS = 75_000;

export interface ResettingServer {
  base: string;
  /** The requests the server has read whole. */
  whole(): Promise<number>;
  close(): Promise<void>;
}

/** Runs `resetting-server.mjs`, killed at its deadline, under the certificate and key at the two URLs. */
export async function startResettingServer(
  scheme: "http" | "https",
  cert: URL,
  key: URL,
): Promise<ResettingServer> {
  const child = fork(
    new URL("./resetting-server.mjs", import.meta.url),
    [scheme, fileURLToPath(cert), fileURLToPath(key)],
    { execArgv: [] },
  );
  const closed = new Promise<void>((resolve) => child.once("close", () => resolve()));
  const deadline = setTimeout(() => child.kill("SIGKILL"), RESETTING_SERVER_LIMIT_MS);
  const said = <T>(): Promise<T> =>
    Promise.race([
      new Promise<T>((resolve) => child.once("message", (message) => resolve(message as T))),
      closed.then((): never => {
        throw new Error("the resetting server ended before it answered");
      }),
    ]);
  const { port } = await said<{ port: number }>();
  return {
    base: `${scheme}://127.0.0.1:${String(port)}`,
    whole: async () => {
      const answer = said<{ whole: number }>();
      // Without a callback node emits a send that fails, the child gone, as an uncaught `error`.
      child.send("whole", () => undefined);
      return (await answer).whole;
    },
    close: async () => {
      clearTimeout(deadline);
      child.kill();
      await closed;
    },
  };
}
