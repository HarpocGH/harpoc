import { once } from "node:events";
import { connect, createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPeerUidLookup } from "@harpoc/egress-proxy";
import { assertTierAvailable } from "./helpers/platform-tiers.js";
import { CHILD_TIMEOUT_MS, runAs, startNodeAs, type CliServer } from "./helpers/spawn-cli.js";

/**
 * The peer's uid on a real kernel (design § 5.1.1, measured before anything is
 * built on it): a listener of the suite's process names, from /proc/net/tcp,
 * the uid of a client started as each account of the `two-uid` tier and of one
 * of its own. Linux only; where the tier is required, a missing user or a
 * refused sudo fails instead of skipping.
 */

const VAULT_USER = process.env["HARPOC_TWO_UID_VAULT_USER"];
const AGENT_USER = process.env["HARPOC_TWO_UID_AGENT_USER"];

const STAYING_CLIENT = [
  "const socket = require('node:net').connect(Number(process.argv[1]), '127.0.0.1');",
  "socket.on('error', () => { process.exitCode = 1; });",
  "socket.resume();",
].join("\n");

const LEAVING_CLIENT = [
  "const socket = require('node:net').connect(Number(process.argv[1]), '127.0.0.1');",
  "socket.on('error', () => { process.exitCode = 1; });",
  "socket.on('connect', () => socket.destroy());",
].join("\n");

describe.skipIf(process.platform !== "linux")(
  "the peer's uid from /proc/net/tcp (Linux only: two accounts through sudo -n -u)",
  () => {
    let available = false;
    let vault = "";
    let agent = "";
    const uids = new Map<string, number>();
    let server: Server | undefined;
    let port = 0;
    const lookup = createPeerUidLookup();

    function accepted(): Promise<Socket> {
      return once(server as Server, "connection", {
        signal: AbortSignal.timeout(CHILD_TIMEOUT_MS),
      }).then(([connection]) => {
        const socket = connection as Socket;
        socket.on("error", () => undefined);
        return socket;
      });
    }

    async function exited(client: CliServer): Promise<void> {
      const close = await client.closed();
      expect(close, client.stderrSoFar()).toEqual({ code: 0, signal: null });
    }

    async function namesItsAccount(user: string): Promise<void> {
      const connection = accepted();
      const client = startNodeAs(user, ["-e", STAYING_CLIENT, String(port)]);
      let socket: Socket | undefined;
      try {
        socket = await connection;
        expect(await lookup(socket)).toBe(uids.get(user));
      } finally {
        socket?.destroy();
        await exited(client);
      }
    }

    beforeAll(async () => {
      let probeError: unknown;
      try {
        if (VAULT_USER === undefined || AGENT_USER === undefined) {
          throw new Error("HARPOC_TWO_UID_VAULT_USER and HARPOC_TWO_UID_AGENT_USER are not set");
        }
        for (const user of [VAULT_USER, AGENT_USER]) {
          const probe = await runAs(user, [process.execPath, "--version"]);
          if (probe.code !== 0) {
            throw new Error(`sudo -n -u ${user} cannot run node: ${probe.stderr.trim()}`);
          }
        }
        available = true;
      } catch (err) {
        probeError = err;
      }
      assertTierAvailable("two-uid", available, probeError);
      if (!available) return;
      vault = VAULT_USER as string;
      agent = AGENT_USER as string;
      for (const user of [vault, agent]) {
        const id = await runAs(user, ["id", "-u"]);
        expect(id.code, id.stderr).toBe(0);
        uids.set(user, Number(id.stdout.trim()));
      }
      // Paused, an accepted socket never reads the client's FIN: an exited
      // client is then judged by its line in the table, not by the socket's end.
      server = createServer({ pauseOnConnect: true });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      port = (server.address() as AddressInfo).port;
    });

    afterAll(async () => {
      if (server === undefined) return;
      const listener = server;
      await new Promise<void>((resolve, reject) => {
        listener.close((err) => (err ? reject(err) : resolve()));
      });
    });

    it("a client started as the agent user is named by the agent's uid", async (ctx) => {
      if (!available) return ctx.skip();
      await namesItsAccount(agent);
    });

    it("a client started as the vault user is named by the vault user's uid", async (ctx) => {
      if (!available) return ctx.skip();
      await namesItsAccount(vault);
    });

    it("a client of the suite's own process is named by the suite's uid, distinct from both accounts'", async (ctx) => {
      if (!available) return ctx.skip();
      const own = (process.getuid as () => number)();
      expect(new Set([own, ...uids.values()]).size).toBe(3);
      const connection = accepted();
      const client = connect(port, "127.0.0.1");
      client.on("error", () => undefined);
      let socket: Socket | undefined;
      try {
        socket = await connection;
        expect(await lookup(socket)).toBe(own);
      } finally {
        socket?.destroy();
        client.destroy();
      }
    });

    it("a client that connected and exited before the lookup is named by nobody", async (ctx) => {
      if (!available) return ctx.skip();
      const connection = accepted();
      const client = startNodeAs(agent, ["-e", LEAVING_CLIENT, String(port)]);
      let socket: Socket | undefined;
      try {
        socket = await connection;
        await exited(client);
        expect(await lookup(socket)).toBeUndefined();
      } finally {
        socket?.destroy();
      }
    });
  },
);
