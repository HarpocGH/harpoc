import { createServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { watchUnhandled } from "@harpoc/test-utils";
import type { DbConnectOptions } from "./db-adapters.js";
import { createPinnedLookup } from "./http-injector.js";
import { RedisAdapter } from "./redis-adapter.js";

type Drop = "fin-on-connect" | "reset-after-hello" | "fin-at-command";

const COMMAND = "GET";

interface DropServer {
  readonly port: number;
  readonly connections: number;
  close(): Promise<void>;
}

/**
 * A loopback listener that drops every connection: a FIN at once, a reset after the client's first
 * bytes, or a FIN at `COMMAND`, every command before it answered `+OK`.
 */
async function startDropServer(drop: Drop): Promise<DropServer> {
  const sockets = new Set<Socket>();
  let connections = 0;
  const server = createServer((socket) => {
    connections++;
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    if (drop === "fin-on-connect") socket.end();
    else if (drop === "reset-after-hello") socket.once("data", () => socket.resetAndDestroy());
    else answerUntilCommand(socket);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    port,
    get connections() {
      return connections;
    },
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    },
  };
}

function answerUntilCommand(socket: Socket): void {
  let received = "";
  let answered = 0;
  socket.on("error", () => undefined);
  socket.on("data", (chunk: Buffer) => {
    received += chunk.toString("latin1");
    if (received.includes(`\r\n${COMMAND}\r\n`)) {
      socket.end();
      return;
    }
    const commands = received.match(/\*\d+\r\n/g)?.length ?? 0;
    socket.write("+OK\r\n".repeat(commands - answered));
    answered = commands;
  });
}

function opts(port: number): DbConnectOptions {
  return {
    host: "127.0.0.1",
    address: "127.0.0.1",
    port,
    user: "default",
    password: "pw",
    database: "0",
    tls: false,
    pqKeyExchange: false,
    timeoutMs: 1_000,
    lookup: createPinnedLookup(new Map()),
  };
}

/** What the adapter's use of `command` ends in, `"pending"` where it has not ended after 5 s. */
async function outcomeOf(port: number, command: string[]): Promise<Error | "resolved" | "pending"> {
  let guard: NodeJS.Timeout | undefined;
  const outcome = await Promise.race([
    new RedisAdapter().execute(opts(port), command).then(
      () => "resolved" as const,
      (err: unknown) => err as Error,
    ),
    new Promise<"pending">((resolve) => {
      guard = setTimeout(() => resolve("pending"), 5_000);
    }),
  ]);
  clearTimeout(guard);
  return outcome;
}

/**
 * An endpoint that drops the socket. node-redis emits `error` on the client
 * for every socket failure. During the handshake its `connect()` rejects with
 * or without a listener (@redis/client 6.3.1); after it, with no listener, the
 * emit throws inside the socket's own event handler — an uncaught exception,
 * which would end the vault process — and strands the command. Its default
 * reconnect strategy retries forever. The adapter runs one command on a
 * throwaway client: it listens, and it never reconnects.
 */
describe("RedisAdapter against an endpoint that drops the socket (the real driver)", () => {
  let server: DropServer | undefined;

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it.each([["fin-on-connect"], ["reset-after-hello"]] as const)(
    "%s: execute rejects within the budget, raises no uncaught exception and never reconnects",
    async (drop) => {
      const watched = watchUnhandled();
      try {
        server = await startDropServer(drop);
        const outcome = await outcomeOf(server.port, ["PING"]);
        expect(outcome).toBeInstanceOf(Error);
        expect((outcome as Error).message).toMatch(/socket closed unexpectedly|ECONNRESET/i);
        // The socket's second error (the reset's ECONNRESET, the FIN's close)
        // reaches the client a few event-loop turns after the rejection; its
        // absence has no product event to await.
        await new Promise((resolve) => setTimeout(resolve, 300));
        expect(watched.exceptions.map((err) => (err as Error).message)).toEqual([]);
        expect(watched.rejections.length).toBe(0);
        expect(server.connections).toBe(1);
      } finally {
        watched.stop();
      }
    },
  );

  it("a socket dropped at the command, the handshake completed: execute rejects with the drop's error, not the deadline's, and nothing goes unhandled", async () => {
    server = await startDropServer("fin-at-command");
    const watched = watchUnhandled();
    try {
      const outcome = await outcomeOf(server.port, [COMMAND, "key"]);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(watched.exceptions.length).toBe(0);
      expect(watched.rejections.length).toBe(0);
      expect(outcome).toBeInstanceOf(Error);
      expect((outcome as Error).message).toBe("Socket closed unexpectedly");
    } finally {
      watched.stop();
    }
  });
});
