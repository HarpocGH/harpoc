import { request as httpRequest } from "node:http";
import { Server, connect, createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock, MockInstance } from "vitest";
import { ErrorCode, VaultState } from "@harpoc/shared";
import { answerLocalhost, expectVaultError, isIpv6BindUnavailable } from "@harpoc/test-utils";
import type { LocalhostResolver } from "@harpoc/test-utils";

const { createAppSpy } = vi.hoisted(() => ({
  createAppSpy: vi.fn<
    (
      engine: unknown,
      options?: { allowedHostSet?: ReadonlySet<string> },
    ) => { fetch: (request: Request) => Response | Promise<Response> }
  >(() => ({ fetch: () => new Response("served") })),
}));

vi.mock("./app.js", () => ({ createApp: createAppSpy }));

import { startServer } from "./server.js";

const NOT_LOOPBACK = "REST API: localhost resolves to an address that is not loopback";
const ANSWERS_OFF_LOOPBACK: [string, string[]][] = [
  ["the unspecified address", ["0.0.0.0"]],
  ["an address off loopback beside 127.0.0.1", ["127.0.0.1", "203.0.113.7"]],
  ["a private address beside ::1", ["::1", "10.0.0.1"]],
];

type Started = Awaited<ReturnType<typeof startServer>>;

let listen: MockInstance<Server["listen"]>;
let resolver: LocalhostResolver | undefined;
let auditServerStart: Mock;
const started: Started[] = [];

function engine(): never {
  return { getState: () => VaultState.UNLOCKED, auditServerStart } as never;
}

/** A port nothing listens on a moment ago: bound on loopback, read and closed. */
async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

/** Whether a TCP connect to the port on the host is accepted. */
function accepts(port: number, host: string): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = connect(port, host);
    probe.setTimeout(2_000, () => probe.destroy());
    probe.on("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.on("error", () => resolve(false));
    probe.on("close", () => resolve(false));
  });
}

/** The start, a listener that came up kept for the teardown. */
function starting(options: Parameters<typeof startServer>[0]): Promise<Started> {
  return startServer(options).then((server) => {
    started.push(server);
    return server;
  });
}

/** What each bind of the row left listening. */
function boundAddresses(): (AddressInfo | string | null)[] {
  return listen.mock.contexts.map((server) => (server as Server).address());
}

function get(host: string, port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host, port, path: "/", headers: { host: "localhost" } }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        body += chunk;
      });
      res.on("end", () => resolve(body));
    });
    req.on("error", reject);
    req.end();
  });
}

/** The status under these headers, the connection made to the address whatever they name. */
function statusUnder(
  address: string,
  port: number,
  headers: Record<string, string>,
): Promise<number | undefined> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: address, port, path: "/api/v1/health", headers, agent: false },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      },
    );
    req.on("error", reject);
    req.end();
  });
}

describe("startServer on the name localhost", () => {
  beforeEach(() => {
    auditServerStart = vi.fn();
    listen = vi.spyOn(Server.prototype, "listen");
    vi.spyOn(console, "log").mockImplementation(() => undefined);
  });

  afterEach(async () => {
    resolver?.restore();
    resolver = undefined;
    listen.mockRestore();
    vi.restoreAllMocks();
    createAppSpy.mockClear();
    await Promise.all(
      started
        .splice(0)
        .map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
    );
  });

  it.each(ANSWERS_OFF_LOOPBACK)(
    "a lookup that answers %s is INVALID_INPUT naming the reason, before anything listens and before any row: nothing bound, the port free",
    async (_case, answers) => {
      const port = await freePort();
      listen.mockClear();
      resolver = answerLocalhost(answers);

      const start = starting({ engine: engine(), port, hostname: "localhost" });
      await start.catch(() => undefined);

      expect(boundAddresses()).toEqual([]);
      const err = await expectVaultError(() => start, ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(NOT_LOOPBACK);
      expect(err.details).toBeUndefined();
      expect(listen).toHaveBeenCalledTimes(0);
      expect(await Promise.all([accepts(port, "127.0.0.1"), accepts(port, "::1")])).toEqual([
        false,
        false,
      ]);
      expect(auditServerStart).toHaveBeenCalledTimes(0);
      expect(createAppSpy).toHaveBeenCalledTimes(0);
      expect(resolver.promisesLookup.mock.calls).toEqual([["localhost", { all: true }]]);
    },
  );

  it("a lookup that fails is the bind's own refusal, naming localhost, the port and the errno, before anything listens and before any row", async () => {
    resolver = answerLocalhost(
      Object.assign(new Error("getaddrinfo ENOTFOUND localhost"), { code: "ENOTFOUND" }),
    );

    const err = await expectVaultError(
      () => starting({ engine: engine(), port: 4100, hostname: "localhost" }),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toBe("REST API: cannot listen on localhost:4100 (ENOTFOUND)");
    expect(err.details).toEqual({ errno: "ENOTFOUND" });
    expect(listen).toHaveBeenCalledTimes(0);
    expect(auditServerStart).toHaveBeenCalledTimes(0);
  });

  it.for([
    [["::1", "127.0.0.1"], "::1"],
    [["127.0.0.1", "::1"], "127.0.0.1"],
  ] as [string[], string][])(
    "a lookup that answers %j binds its first answer, %s, as an address: listen asks the system for no name, the row and the line keep localhost, and the listener answers (skips where the host cannot bind ::1)",
    async ([answers, address], ctx) => {
      resolver = answerLocalhost(answers);
      const lines = vi.spyOn(console, "log").mockImplementation(() => undefined);

      let server: Started;
      try {
        server = await starting({ engine: engine(), port: 0, hostname: "localhost" });
      } catch (err) {
        if (!isIpv6BindUnavailable(err)) throw err;
        return ctx.skip("the host cannot bind ::1");
      }
      const bound = server.address() as AddressInfo;

      expect(bound.address).toBe(address);
      expect(resolver.promisesLookup.mock.calls).toEqual([["localhost", { all: true }]]);
      expect(resolver.lookup.mock.calls.map(([host]) => host)).toEqual([address]);
      expect(auditServerStart.mock.calls).toEqual([
        [{ transport: "rest", tokenless: false, port: bound.port, host: "localhost" }],
      ]);
      expect(lines.mock.calls).toEqual([
        [`[harpoc] REST API listening on localhost:${String(bound.port)}`],
      ]);
      expect(await get(address, bound.port)).toBe("served");
    },
  );

  it.each<
    [string, { hostname: string; answers: string[]; allowedHosts?: string[]; held: string[] }]
  >([
    [
      "localhost, answered 127.0.0.2, holds the three names and 127.0.0.2",
      {
        hostname: "localhost",
        answers: ["127.0.0.2"],
        held: ["127.0.0.1", "127.0.0.2", "::1", "localhost"],
      },
    ],
    [
      "localhost, answered 127.0.0.2 and 127.0.0.3, holds the three names and the first answer alone",
      {
        hostname: "localhost",
        answers: ["127.0.0.2", "127.0.0.3"],
        held: ["127.0.0.1", "127.0.0.2", "::1", "localhost"],
      },
    ],
    [
      "localhost, answered ::ffff:127.0.0.1, with an allowed host, holds the three names, that host and ::ffff:7f00:1",
      {
        hostname: "localhost",
        answers: ["::ffff:127.0.0.1"],
        allowedHosts: ["vault.example"],
        held: ["127.0.0.1", "::1", "::ffff:7f00:1", "localhost", "vault.example"],
      },
    ],
    [
      "127.0.0.2, given as that address with an allowed host, holds that host alone",
      {
        hostname: "127.0.0.2",
        answers: [],
        allowedHosts: ["vault.example"],
        held: ["vault.example"],
      },
    ],
  ])(
    "the set handed to createApp for the host %s",
    async (_case, { hostname, answers, allowedHosts, held }) => {
      resolver = answerLocalhost(answers);

      // The set is handed on ahead of the bind, which a host may refuse for any address but 127.0.0.1.
      await starting({ engine: engine(), port: 0, hostname, allowedHosts }).catch(
        (err: unknown) => {
          if (!isIpv6BindUnavailable(err)) throw err;
        },
      );

      expect(createAppSpy).toHaveBeenCalledTimes(1);
      const handed = createAppSpy.mock.calls[0]?.[1]?.allowedHostSet;
      expect([...(handed as ReadonlySet<string>)].sort()).toEqual(held);
    },
  );

  it.for([
    ["127.0.0.2", "127.0.0.2", "127.0.0.3"],
    ["::ffff:127.0.0.1", "[::ffff:7f00:1]", "[::ffff:7f00:2]"],
  ] as [string, string, string][])(
    "bound to %s, a request whose Host, and Origin where it has one, is that address as a browser writes it, %s, is served; %s and a foreign name are answered 421 in either (skips where the host cannot bind the address)",
    async ([address, host, other], ctx) => {
      const { createApp } = await vi.importActual<typeof import("./app.js")>("./app.js");
      createAppSpy.mockImplementationOnce((vault, options) =>
        createApp(vault as never, options as never),
      );
      resolver = answerLocalhost([address]);

      let server: Started;
      try {
        server = await starting({ engine: engine(), port: 0, hostname: "localhost" });
      } catch (err) {
        if (!isIpv6BindUnavailable(err)) throw err;
        return ctx.skip(`the host cannot bind ${address}`);
      }
      const bound = server.address() as AddressInfo;
      const link = new URL(
        `http://${bound.family === "IPv6" ? `[${bound.address}]` : bound.address}:${String(bound.port)}/ui`,
      );
      expect(bound.address).toBe(address);
      expect(link.host).toBe(`${host}:${String(bound.port)}`);

      const under = (headers: Record<string, string>): Promise<number | undefined> =>
        statusUnder(address, bound.port, headers);
      expect(await under({ host: link.host })).toBe(200);
      expect(await under({ host: link.host, origin: link.origin })).toBe(200);
      for (const refused of [`${other}:${String(bound.port)}`, "evil.example"]) {
        expect(await under({ host: refused }), refused).toBe(421);
        expect(await under({ host: link.host, origin: `http://${refused}` }), refused).toBe(421);
      }
    },
  );
});
