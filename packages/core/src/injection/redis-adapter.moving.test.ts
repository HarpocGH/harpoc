import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import tls from "node:tls";
import type { ConnectionOptions } from "node:tls";
import { injectionPolicyInputSchema } from "@harpoc/shared";
import { pqPeerOptions, unhandledDuring } from "@harpoc/test-utils";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { FIXTURE_CERT_PEM, FIXTURE_KEY_PEM, FIXTURE_NAME } from "./__fixtures__/db-tls-servers.js";
import { DatabaseInjector } from "./database-injector.js";

const VALUE = new TextEncoder().encode("dbuser:dbpass");

async function listening(server: tls.Server | ReturnType<typeof createServer>): Promise<number> {
  server.on("connection", (socket) => onTestFinished(() => void socket.destroy()));
  onTestFinished(() => new Promise<void>((resolve) => server.close(() => resolve())));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}

/** A server that answers PING with a MOVING push, which names `endpoint` or none, and the reply. */
function startMovingRedis(endpoint: string | null): Promise<number> {
  const named = endpoint === null ? "_\r\n" : `$${endpoint.length}\r\n${endpoint}\r\n`;
  const moving = `>4\r\n$6\r\nMOVING\r\n:1\r\n:1\r\n${named}`;
  const server = tls.createServer(
    { cert: FIXTURE_CERT_PEM, key: FIXTURE_KEY_PEM, ...pqPeerOptions("hybrid-only") },
    (socket) => {
      socket.on("error", () => undefined);
      socket.on("data", (chunk) => {
        for (const [, name] of chunk.toString("latin1").matchAll(/\*\d+\r\n\$\d+\r\n(\w+)/g)) {
          socket.write(name === "PING" ? `${moving}+PONG\r\n` : "+OK\r\n");
        }
      });
    },
  );
  return listening(server);
}

describe.each([
  ["with the field", true],
  ["without it", false],
])("a listed redis server that pushes MOVING, %s", (_with, pqKeyExchange) => {
  async function use(port: number): Promise<unknown> {
    const result = await new DatabaseInjector(null).executeWithSecret(
      {
        type: "database",
        engine: "redis",
        host: "127.0.0.1",
        port,
        database: "0",
        command: ["PING"],
      },
      VALUE,
      injectionPolicyInputSchema.parse({
        host_allowlist: [`127.0.0.1:${port}`],
        pq_key_exchange: pqKeyExchange,
      }),
      { database: { ca_pem: FIXTURE_CERT_PEM, servername: FIXTURE_NAME } },
    );
    return result.rows;
  }

  it("the endpoint the push names is not dialled, the use is served", async () => {
    let connections = 0;
    const endpoint = await listening(createServer(() => (connections += 1)));
    const port = await startMovingRedis(`127.0.0.1:${endpoint}`);
    const dials = vi.spyOn(tls, "connect");
    onTestFinished(() => dials.mockRestore());

    const rows = await use(port);

    expect(dials.mock.calls.map(([options]) => (options as ConnectionOptions).port)).toEqual([
      port,
    ]);
    expect(connections).toBe(0);
    expect(rows).toEqual(["PONG"]);
  });

  it("a push that names no endpoint leaves nothing unhandled, the use is served", async () => {
    const port = await startMovingRedis(null);
    let rows: unknown;
    const unhandled = await unhandledDuring(async () => {
      rows = await use(port);
    });
    expect(unhandled.rejections.length).toBe(0);
    expect(unhandled.exceptions.length).toBe(0);
    expect(rows).toEqual(["PONG"]);
  });
});
