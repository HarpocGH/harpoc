import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";

const SERVER_DEADLINE_MS = 25_000;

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
  const deadline = setTimeout(() => child.kill("SIGKILL"), SERVER_DEADLINE_MS);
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
      child.send("whole");
      return (await answer).whole;
    },
    close: async () => {
      clearTimeout(deadline);
      child.kill();
      await closed;
    },
  };
}
