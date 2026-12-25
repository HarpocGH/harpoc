import { connect } from "node:net";
import { describe, expect, it } from "vitest";
import { deadPort } from "./dead-port.js";

const CONNECT_TIMEOUT_MS = 10_000;

function connectError(port: number): Promise<NodeJS.ErrnoException> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1");
    socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("no answer in time")));
    socket.once("connect", () => {
      socket.destroy();
      reject(new Error("the port took a connection"));
    });
    socket.once("error", resolve);
  });
}

describe("deadPort", () => {
  it("answers a loopback port that refuses a connection", async () => {
    const port = await deadPort();
    expect((await connectError(port)).code).toBe("ECONNREFUSED");
  });
});
