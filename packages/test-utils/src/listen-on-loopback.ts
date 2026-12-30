import type { AddressInfo, Server, Socket } from "node:net";

export interface LoopbackListener {
  port: number;
  /** Ends the connections that are still open too, which `server.close()` waits for. */
  close(): Promise<void>;
}

/**
 * Starts `server`, of any protocol over TCP, on a free port of `127.0.0.1`. A connection's error is
 * the row's to observe at its client and is dropped here.
 */
export async function listenOnLoopback(server: Server): Promise<LoopbackListener> {
  const sockets = new Set<Socket>();
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  return {
    port: (server.address() as AddressInfo).port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}
