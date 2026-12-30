import { once } from "node:events";
import { connect, createServer } from "node:net";
import { expect, it, vi } from "vitest";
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

it("listenOnLoopback rejects with the server's error where the listen is refused", async () => {
  const refused = Object.assign(new Error("listen EADDRINUSE"), { code: "EADDRINUSE" });
  const server = createServer();
  vi.spyOn(server, "listen").mockImplementation(() => {
    setImmediate(() => server.emit("error", refused));
    return server;
  });
  await expect(listenOnLoopback(server)).rejects.toBe(refused);
});

it("listenOnLoopback leaves no error listener on a server it started, which would hide a later error of it", async () => {
  const server = createServer();
  const { close } = await listenOnLoopback(server);
  expect(server.listenerCount("error")).toBe(0);
  await close();
});
