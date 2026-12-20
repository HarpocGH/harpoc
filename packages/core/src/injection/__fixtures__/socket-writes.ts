import type { Socket } from "node:net";

/**
 * Waits, in turns of the event loop and at most `maxTurns` of them, until node has called back
 * every write `socket` holds (`writableLength` 0); answers whether it has. A write pending when the
 * socket is destroyed is called back after its `close`.
 */
export async function writesCalledBack(socket: Socket, maxTurns = 100): Promise<boolean> {
  for (let turn = 0; socket.writableLength > 0 && turn < maxTurns; turn += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  return socket.writableLength === 0;
}
