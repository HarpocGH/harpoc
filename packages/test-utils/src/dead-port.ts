import { connect, createServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";

/**
 * A loopback port nothing listens on and nothing is handed: the local port of a connection held
 * open until the worker ends. On macOS another listener can still take it (read in BSD's bind, not
 * run: a listener with `SO_REUSEADDR`, which libuv sets, conflicts with no connected socket).
 */
export async function deadPort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const accepted = new Promise<Socket>((resolve) => server.once("connection", resolve));
  const held = connect((server.address() as AddressInfo).port, "127.0.0.1");
  await new Promise<void>((resolve, reject) => {
    held.once("connect", resolve);
    held.once("error", reject);
  });
  for (const socket of [held, await accepted]) {
    socket.on("error", () => undefined);
    socket.unref();
  }
  server.close();
  return held.localPort as number;
}
