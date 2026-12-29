import { once } from "node:events";
import { connect, createServer } from "node:net";
import { expect, it } from "vitest";
import { listenOnLoopback } from "./listen-on-loopback.js";

it("listenOnLoopback answers the port it took, and its close ends a connection that is open", async () => {
  const server = createServer();
  const { port, close } = await listenOnLoopback(server);
  const accepted = once(server, "connection");
  const client = connect(port, "127.0.0.1");
  client.on("error", () => undefined);
  await Promise.all([accepted, once(client, "connect")]);
  const ended = once(client, "close");

  await close();
  await ended;

  expect(server.listening).toBe(false);
});
