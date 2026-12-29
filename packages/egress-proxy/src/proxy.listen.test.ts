import { spawn } from "node:child_process";
import { X509Certificate, randomBytes } from "node:crypto";
import { promises as dnsPromises } from "node:dns";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { Server, connect, createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createCa } from "@harpoc/cert-manager";
import { prepareUnixSocketPath } from "@harpoc/core";
import { ErrorCode, VaultError, maxUnixSocketPathBytes } from "@harpoc/shared";
import type { ProxyCaOptions, ProxyClassicalOptions } from "./ca.js";
import type { PassConnectSpec } from "./pass-connect.js";
import { createEgressProxy } from "./proxy.js";
import type { EgressProxy, ProxyEngine } from "./proxy.js";
import { p256Ca } from "./__fixtures__/core-ca.js";
import { SECRET_VALUE, TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";
import { onPlatform, stubPlatform } from "./__fixtures__/platform.js";
import {
  PROXY_CLIENT_TIMEOUT_MS,
  proxyRequest,
  socketAccepts,
} from "./__fixtures__/proxy-client.js";
import { startUpstream } from "./__fixtures__/upstream-server.js";
import type { UpstreamFixture } from "./__fixtures__/upstream-server.js";
import {
  answerLocalhost,
  expectAbsent,
  expectVaultError,
  isIpv6BindUnavailable,
} from "@harpoc/test-utils";

/** `chmodSync` refused by a row; `rmSync` read for the proxy's own removal of a socket's file, which node's own close of a Unix socket server unlinks too. */
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, chmodSync: vi.fn(actual.chmodSync), rmSync: vi.fn(actual.rmSync) };
});

vi.mock("@harpoc/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/core")>();
  return { ...actual, prepareUnixSocketPath: vi.fn(actual.prepareUnixSocketPath) };
});

const REAL_PLATFORM = process.platform;
const MARKER = "zq-foreign-text-marker";
const SPEC: PassConnectSpec = {
  agent: "a",
  entries: [
    { host: "*", port: 443 },
    { host: "[2001:db8::1]", port: 8443 },
  ],
  deny: [{ host: "downloads.claude.ai" }, { host: "*.x.example", port: 8443 }],
  tunnels: 8,
};
/** `SPEC` as the TCP listener's start row records it. */
const RECORDED = {
  agent: "a",
  hosts: ["*:443", "[2001:db8::1]:8443"],
  deny: ["downloads.claude.ai", "*.x.example:8443"],
  tunnels: 8,
};

let double: EngineDouble;
let proxy: EgressProxy;
/** The proxies a row made with `withSpecs` or `withCa`. */
const specProxies: EgressProxy[] = [];

beforeEach(() => {
  double = engineDouble();
  proxy = createEgressProxy({ engine: double.engine });
});

afterEach(async () => {
  await proxy.close();
  await Promise.all(specProxies.splice(0).map((created) => created.close()));
});

function withSpecs(
  passConnect: readonly PassConnectSpec[],
  engine: ProxyEngine = double.engine,
): EgressProxy {
  const created = createEgressProxy({ engine, passConnect });
  specProxies.push(created);
  return created;
}

const CA_HOSTS = ["ca.example"];
const PRIMARY = createCa({ permittedHosts: CA_HOSTS, validityDays: 30, algorithm: "ml-dsa-65" });
const CLASSICAL = createCa({ permittedHosts: CA_HOSTS, validityDays: 29, algorithm: "p-384" });
const CA_OPTIONS: ProxyCaOptions = {
  certPem: PRIMARY.certPem,
  keyPem: PRIMARY.keyPem,
  hosts: CA_HOSTS,
};
const CLASSICAL_OPTIONS: ProxyClassicalOptions = {
  agents: ["agent-b", "agent-c"],
  chain: { certPem: CLASSICAL.certPem, keyPem: CLASSICAL.keyPem },
  keyAlgorithm: "EC P-384",
};

const endOf = (certPem: string): Date => new Date(new X509Certificate(certPem).validTo);
const PRIMARY_END = endOf(PRIMARY.certPem);

/** A classical chain that ends at `end`. */
function classicalEnding(end: Date): { certPem: string; keyPem: string } {
  return createCa({
    permittedHosts: CA_HOSTS,
    validityDays: 60,
    algorithm: "p-384",
    latest: end,
  });
}

function withCa(ca: ProxyCaOptions | undefined, classical?: ProxyClassicalOptions): EgressProxy {
  const created = createEgressProxy({ engine: double.engine, ca, classical });
  specProxies.push(created);
  return created;
}

/** Whether a TCP connect to the loopback port is accepted. */
function tcpAccepts(port: number, host = "127.0.0.1"): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = connect(port, host);
    probe.setTimeout(PROXY_CLIENT_TIMEOUT_MS, () => probe.destroy());
    probe.on("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.on("error", () => resolve(false));
  });
}

function failNextBind(listen: MockInstance<Server["listen"]>, err: Error): void {
  listen.mockImplementationOnce(function (this: Server) {
    process.nextTick(() => this.emit("error", err));
    return this;
  });
}

const REAL_LISTEN = Server.prototype.listen as unknown as (
  this: Server,
  ...args: unknown[]
) => Server;

/** The next bind runs, then `closing` is closed before the listener's callback: a close between a bind and its row. Settles with the close, the bound address and the server that bound it. */
function closeAtNextBind(
  listen: MockInstance<Server["listen"]>,
  closing: EgressProxy,
): Promise<{ closed: Promise<void>; address: AddressInfo | string | null; server: Server }> {
  return new Promise((resolve) => {
    listen.mockImplementationOnce(function (this: Server, ...args: unknown[]) {
      const listening = args.pop() as () => void;
      return REAL_LISTEN.call(this, ...args, () => {
        const address = this.address();
        resolve({ closed: closing.close(), address, server: this });
        listening();
      });
    });
  });
}

/** The next bind is asked for, then `closing` is closed at once, before the listening tick, where node emits `close` and never `listening`. Settles with the close and the server. */
function closeBeforeListening(
  listen: MockInstance<Server["listen"]>,
  closing: EgressProxy,
): Promise<{ closed: Promise<void>; server: Server }> {
  return new Promise((resolve) => {
    listen.mockImplementationOnce(function (this: Server, ...args: unknown[]) {
      REAL_LISTEN.call(this, ...args);
      resolve({ closed: closing.close(), server: this });
      return this;
    });
  });
}

describe("listenTcp", () => {
  it.each(["0.0.0.0", "::", "192.168.1.10"])(
    "refuses the non-loopback host %s before anything binds or is recorded",
    async (host) => {
      const err = await expectVaultError(() => proxy.listenTcp(0, host), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(
        `Egress proxy: the TCP listener binds loopback only (127.0.0.1, ::1 or localhost), not ${JSON.stringify(host)}`,
      );
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    },
  );

  it.each([-1, 65_536, 1.5, Number.NaN])("refuses port %s before any bind", async (port) => {
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      const err = await expectVaultError(
        () => proxy.listenTcp(port, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(`Egress proxy: port ${String(port)} is not 0-65535`);
      expect(listen).toHaveBeenCalledTimes(0);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    } finally {
      listen.mockRestore();
    }
  });

  it("serves port 0 on a port the system picks", async () => {
    const { port } = await proxy.listenTcp(0, "127.0.0.1");

    expect(Number.isInteger(port) && port > 0 && port <= 65_535).toBe(true);
    expect(await tcpAccepts(port)).toBe(true);
  });

  it("binds loopback and writes one server.start row with transport proxy, after the bind", async () => {
    const { port } = await proxy.listenTcp(0, "127.0.0.1");

    expect(port).toBeGreaterThan(0);
    expect(await tcpAccepts(port)).toBe(true);
    expect(double.auditServerStart).toHaveBeenCalledTimes(1);
    expect(double.auditServerStart).toHaveBeenCalledWith({
      transport: "proxy",
      tokenless: false,
      port,
      host: "127.0.0.1",
    });
  });

  it("a taken port is INVALID_INPUT naming the address and EADDRINUSE, never node's text, details.errno, and writes no row", async () => {
    const holder = createServer();
    await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", resolve));
    const taken = (holder.address() as AddressInfo).port;
    try {
      const err = await expectVaultError(
        () => proxy.listenTcp(taken, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      expectAbsent(err.message, "address already in use");
      expect(err.message).toBe(
        `Egress proxy: another process is listening on 127.0.0.1:${String(taken)} (EADDRINUSE)`,
      );
      expect(err.details).toEqual({ errno: "EADDRINUSE" });
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    } finally {
      await new Promise<void>((resolve) => holder.close(() => resolve()));
    }
  });

  it("an unwritable start row undoes the bind", async () => {
    let bound = 0;
    const probe = createEgressProxy({
      engine: {
        ...double.engine,
        auditServerStart: (options) => {
          bound = options.port ?? 0;
          throw VaultError.vaultLocked();
        },
      },
    });
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      await expectVaultError(() => probe.listenTcp(0, "127.0.0.1"), ErrorCode.VAULT_LOCKED);

      expect(bound).toBeGreaterThan(0);
      expect(listen).toHaveBeenCalledTimes(1);
      expect((listen.mock.contexts[0] as Server).listening).toBe(false);
    } finally {
      listen.mockRestore();
      await probe.close();
    }
  });

  it("a start row that throws no VaultError is INTERNAL_ERROR naming the bound address in fixed words, never its text, and undoes the bind", async () => {
    let bound = 0;
    const probe = createEgressProxy({
      engine: {
        ...double.engine,
        auditServerStart: (options) => {
          bound = options.port ?? 0;
          throw new Error(MARKER);
        },
      },
    });
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      const err = await expectVaultError(
        () => probe.listenTcp(0, "127.0.0.1"),
        ErrorCode.INTERNAL_ERROR,
      );
      expectAbsent(err.message, MARKER, "the message");
      expect(err.message).toBe(
        `Egress proxy: the start on 127.0.0.1:${String(bound)} could not be recorded (unknown error)`,
      );
      expect(err.details).toBeUndefined();
      expect(bound).toBeGreaterThan(0);
      expect(listen).toHaveBeenCalledTimes(1);
      expect((listen.mock.contexts[0] as Server).listening).toBe(false);
    } finally {
      listen.mockRestore();
      await probe.close();
    }
  });

  it("close() closes the listener and is idempotent", async () => {
    const listen = vi.spyOn(Server.prototype, "listen");
    let made: Server[];
    try {
      await proxy.listenTcp(0, "127.0.0.1");
      made = [...listen.mock.contexts] as Server[];
    } finally {
      listen.mockRestore();
    }
    expect(made).toHaveLength(1);
    const server = made[0] as Server;
    expect(server.listening).toBe(true);

    await proxy.close();
    await proxy.close();

    expect(server.listening).toBe(false);
  });

  describe("through a spy on Server.prototype.listen", () => {
    let listen: MockInstance<Server["listen"]>;
    let observed: EgressProxy | undefined;

    beforeEach(() => {
      listen = vi.spyOn(Server.prototype, "listen");
    });

    afterEach(async () => {
      listen.mockRestore();
      await observed?.close();
      observed = undefined;
    });

    it("a bind refused EACCES is INVALID_INPUT naming the address and the errno, never node's text, details.errno, and writes no row", async () => {
      failNextBind(
        listen,
        Object.assign(new Error("listen EACCES: permission denied 127.0.0.1:0"), {
          code: "EACCES",
          syscall: "listen",
        }),
      );

      const err = await expectVaultError(
        () => proxy.listenTcp(0, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      expectAbsent(err.message, "permission denied");
      expect(err.message).toBe("Egress proxy: cannot listen on 127.0.0.1:0 (EACCES)");
      expect(err.details).toEqual({ errno: "EACCES" });
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    });

    it.each([
      ["127.0.0.1", "127.0.0.1:0"],
      ["::1", "[::1]:0"],
    ])(
      "after close() on %s is refused INVALID_INPUT as closed before any bind, naming %s: no row",
      async (host, address) => {
        await proxy.close();

        const err = await expectVaultError(() => proxy.listenTcp(0, host), ErrorCode.INVALID_INPUT);

        expect(err.message).toBe(`Egress proxy: the proxy is closed: ${address}`);
        expect(listen).toHaveBeenCalledTimes(0);
        expect(double.auditServerStart).toHaveBeenCalledTimes(0);
      },
    );

    it("a close() between the bind and its row is refused INVALID_INPUT as closed, the port as asked: nothing listens, no row", async () => {
      const atBind = closeAtNextBind(listen, proxy);

      const err = await expectVaultError(
        () => proxy.listenTcp(0, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      const { closed, address, server } = await atBind;
      await closed;

      expect(err.message).toBe("Egress proxy: the proxy is closed: 127.0.0.1:0");
      expect((address as AddressInfo).port).toBeGreaterThan(0);
      expect(server.listening).toBe(false);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    });

    it("a close() after listen() and before its listening tick is refused INVALID_INPUT as closed, the port as asked: nothing listens, no row", async () => {
      const beforeTick = closeBeforeListening(listen, proxy);

      const err = await expectVaultError(
        () => proxy.listenTcp(0, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      const { closed, server } = await beforeTick;
      await closed;

      expect(err.message).toBe("Egress proxy: the proxy is closed: 127.0.0.1:0");
      expect(err.details).toBeUndefined();
      expect(server.listening).toBe(false);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    });

    it("a bind refused with no errno is INVALID_INPUT naming the address (unknown error), never node's text, no details, and writes no row", async () => {
      failNextBind(listen, new Error("listen failed"));

      const err = await expectVaultError(
        () => proxy.listenTcp(0, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      expectAbsent(err.message, "listen failed");
      expect(err.message).toBe("Egress proxy: cannot listen on 127.0.0.1:0 (unknown error)");
      expect(err.details).toBeUndefined();
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    });

    it("a bind refused with a code off the list is INVALID_INPUT naming the address (unknown error), the code nowhere, no details", async () => {
      failNextBind(listen, Object.assign(new Error(MARKER), { code: MARKER, syscall: "listen" }));

      const err = await expectVaultError(
        () => proxy.listenTcp(0, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );
      expectAbsent(err.message, MARKER, "the message");
      expect(err.message).toBe("Egress proxy: cannot listen on 127.0.0.1:0 (unknown error)");
      expect(err.details).toBeUndefined();
      expect(err.cause).toBeUndefined();
    });

    it("a bind refused EACCES on ::1 is INVALID_INPUT naming the address bracketed ([::1]:0) and the errno", async () => {
      failNextBind(
        listen,
        Object.assign(new Error("listen EACCES: permission denied ::1:0"), {
          code: "EACCES",
          syscall: "listen",
        }),
      );

      const err = await expectVaultError(() => proxy.listenTcp(0, "::1"), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe("Egress proxy: cannot listen on [::1]:0 (EACCES)");
    });

    it("an accept error after the bind is handed to onListenerError once, INTERNAL_ERROR naming the bound address and the errno, never node's text, details.errno", async () => {
      const onListenerError = vi.fn<(err: VaultError) => void>();
      observed = createEgressProxy({ engine: double.engine, onListenerError });
      const { port } = await observed.listenTcp(0, "127.0.0.1");
      expect(listen).toHaveBeenCalledTimes(1);
      const server = listen.mock.contexts[0] as Server;

      server.emit(
        "error",
        Object.assign(new Error("accept ENOBUFS"), { code: "ENOBUFS", syscall: "accept" }),
      );
      expect(onListenerError).toHaveBeenCalledTimes(1);
      const err = onListenerError.mock.calls[0]?.[0] as VaultError;
      expectAbsent(err.message, "accept ");
      expect(err).toBeInstanceOf(VaultError);
      expect(err.code).toBe(ErrorCode.INTERNAL_ERROR);
      expect(err.message).toBe(
        `Egress proxy: the listener on 127.0.0.1:${String(port)} failed (ENOBUFS)`,
      );
      expect(err.details).toEqual({ errno: "ENOBUFS" });
    });

    it("a listener error without a code is handed to onListenerError once, INTERNAL_ERROR naming the bound address (unknown error), never node's text, no details", async () => {
      const onListenerError = vi.fn<(err: VaultError) => void>();
      observed = createEgressProxy({ engine: double.engine, onListenerError });
      const { port } = await observed.listenTcp(0, "127.0.0.1");
      expect(listen).toHaveBeenCalledTimes(1);
      const server = listen.mock.contexts[0] as Server;

      server.emit("error", new Error("accept failed"));
      expect(onListenerError).toHaveBeenCalledTimes(1);
      const err = onListenerError.mock.calls[0]?.[0] as VaultError;
      expectAbsent(err.message, "accept failed");
      expect(err).toBeInstanceOf(VaultError);
      expect(err.code).toBe(ErrorCode.INTERNAL_ERROR);
      expect(err.message).toBe(
        `Egress proxy: the listener on 127.0.0.1:${String(port)} failed (unknown error)`,
      );
      expect(err.details).toBeUndefined();
    });

    it("a listener error with a code off the list is handed to onListenerError naming the bound address (unknown error), the code nowhere, no details", async () => {
      const onListenerError = vi.fn<(err: VaultError) => void>();
      observed = createEgressProxy({ engine: double.engine, onListenerError });
      const { port } = await observed.listenTcp(0, "127.0.0.1");
      const server = listen.mock.contexts[0] as Server;

      server.emit("error", Object.assign(new Error(MARKER), { code: MARKER }));
      expect(onListenerError).toHaveBeenCalledTimes(1);
      const err = onListenerError.mock.calls[0]?.[0] as VaultError;
      expectAbsent(err.message, MARKER, "the message");
      expect(err.message).toBe(
        `Egress proxy: the listener on 127.0.0.1:${String(port)} failed (unknown error)`,
      );
      expect(err.details).toBeUndefined();
      expect(err.cause).toBeUndefined();
    });

    it("with the bound server's address() throwing after the bind, an accept error's emit throws nothing and onListenerError receives once the message naming the port taken at the bind", async () => {
      const onListenerError = vi.fn<(err: VaultError) => void>();
      observed = createEgressProxy({ engine: double.engine, onListenerError });
      const { port } = await observed.listenTcp(0, "127.0.0.1");
      expect(listen).toHaveBeenCalledTimes(1);
      const server = listen.mock.contexts[0] as Server;
      server.address = () => {
        throw Object.assign(new Error("getsockname EBADF"), {
          code: "EBADF",
          syscall: "getsockname",
        });
      };

      expect(() =>
        server.emit(
          "error",
          Object.assign(new Error("accept ENOBUFS"), { code: "ENOBUFS", syscall: "accept" }),
        ),
      ).not.toThrow();
      expect(onListenerError).toHaveBeenCalledTimes(1);
      expect((onListenerError.mock.calls[0]?.[0] as VaultError).message).toBe(
        `Egress proxy: the listener on 127.0.0.1:${String(port)} failed (ENOBUFS)`,
      );
    });

    it("without onListenerError the emit throws nothing and the listener still accepts", async () => {
      const { port } = await proxy.listenTcp(0, "127.0.0.1");
      expect(listen).toHaveBeenCalledTimes(1);
      const server = listen.mock.contexts[0] as Server;

      expect(() =>
        server.emit(
          "error",
          Object.assign(new Error("accept ENOBUFS"), { code: "ENOBUFS", syscall: "accept" }),
        ),
      ).not.toThrow();
      expect(await tcpAccepts(port)).toBe(true);
    });
  });
});

describe("listenTcp on the name localhost", () => {
  const NOT_LOOPBACK = "Egress proxy: localhost resolves to an address that is not loopback";
  let listen: MockInstance<Server["listen"]>;

  beforeEach(() => {
    listen = vi.spyOn(Server.prototype, "listen");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function freePort(): Promise<number> {
    const probe = createServer();
    await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const { port } = probe.address() as AddressInfo;
    await new Promise<void>((resolve) => probe.close(() => resolve()));
    return port;
  }

  it.each([
    ["the unspecified address", ["0.0.0.0"]],
    ["an address off loopback beside 127.0.0.1", ["127.0.0.1", "203.0.113.7"]],
    ["a private address beside ::1", ["::1", "10.0.0.1"]],
  ])(
    "a lookup that answers %s is INVALID_INPUT naming the reason, before anything listens and before any row: nothing bound, the port free",
    async (_case, answers) => {
      const port = await freePort();
      listen.mockClear();
      const resolver = answerLocalhost(answers);

      const start = proxy.listenTcp(port, "localhost");
      await start.catch(() => undefined);

      expect(listen.mock.contexts.map((bound) => (bound as Server).address())).toEqual([]);
      const err = await expectVaultError(() => start, ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(NOT_LOOPBACK);
      expect(err.details).toBeUndefined();
      expect(listen).toHaveBeenCalledTimes(0);
      expect(await tcpAccepts(port)).toBe(false);
      expect(await tcpAccepts(port, "::1")).toBe(false);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
      expect(resolver.promisesLookup.mock.calls).toEqual([["localhost", { all: true }]]);
    },
  );

  it("a lookup that fails is the bind's own refusal, naming localhost, the port and the errno, before anything listens and before any row", async () => {
    answerLocalhost(
      Object.assign(new Error("getaddrinfo ENOTFOUND localhost"), { code: "ENOTFOUND" }),
    );

    const err = await expectVaultError(
      () => proxy.listenTcp(0, "localhost"),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toBe("Egress proxy: cannot listen on localhost:0 (ENOTFOUND)");
    expect(err.details).toEqual({ errno: "ENOTFOUND" });
    expect(listen).toHaveBeenCalledTimes(0);
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it.for([
    [["::1", "127.0.0.1"], "::1"],
    [["127.0.0.1", "::1"], "127.0.0.1"],
  ] as [string[], string][])(
    "a lookup that answers %j binds its first answer, %s, as an address: listen asks the system for no name, the row keeps localhost, and the listener accepts (skips where the host cannot bind ::1)",
    async ([answers, address], ctx) => {
      const resolver = answerLocalhost(answers);

      let port: number;
      try {
        ({ port } = await proxy.listenTcp(0, "localhost"));
      } catch (err) {
        if (!isIpv6BindUnavailable(err)) throw err;
        return ctx.skip("the host cannot bind ::1");
      }

      expect(listen).toHaveBeenCalledTimes(1);
      expect(((listen.mock.contexts[0] as Server).address() as AddressInfo).address).toBe(address);
      expect(resolver.promisesLookup.mock.calls).toEqual([["localhost", { all: true }]]);
      expect(resolver.lookup.mock.calls.map(([host]) => host)).toEqual([address]);
      expect(double.auditServerStart.mock.calls).toEqual([
        [{ transport: "proxy", tokenless: false, port, host: "localhost" }],
      ]);
      expect(await tcpAccepts(port, address)).toBe(true);
    },
  );

  it("a close() while the name is looked up is refused INVALID_INPUT as closed, naming localhost and the port as asked, before any bind: nothing listens, no row", async () => {
    let asked: () => void = () => undefined;
    const lookedUp = new Promise<void>((resolve) => {
      asked = resolve;
    });
    let answer: (answers: unknown) => void = () => undefined;
    vi.spyOn(dnsPromises, "lookup").mockImplementation(
      (() =>
        new Promise((resolve) => {
          answer = resolve;
          asked();
        })) as unknown as typeof dnsPromises.lookup,
    );

    const start = proxy.listenTcp(0, "localhost");
    await Promise.race([lookedUp, start.catch(() => undefined)]);
    await proxy.close();
    answer([
      { address: "::1", family: 6 },
      { address: "127.0.0.1", family: 4 },
    ]);

    const err = await expectVaultError(() => start, ErrorCode.INVALID_INPUT);
    expect(err.message).toBe("Egress proxy: the proxy is closed: localhost:0");
    expect(listen).toHaveBeenCalledTimes(0);
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });
});

describe("the TCP listener's start row and the blind-tunnel specs", () => {
  it("records a spec as passConnect: its agent, its hosts as <host>:<port>, its deny as <host> or <host>:<port>, its tunnels, and no rate key", async () => {
    const { port } = await withSpecs([SPEC]).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [{ transport: "proxy", tokenless: false, port, host: "127.0.0.1", passConnect: [RECORDED] }],
    ]);
  });

  it("records two specs in their order, the second's rate without deny or tunnels", async () => {
    const second: PassConnectSpec = {
      agent: "b",
      entries: [{ host: "api.example.com", port: 443 }],
      rate: 30,
    };

    const { port } = await withSpecs([SPEC, second]).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [
        {
          transport: "proxy",
          tokenless: false,
          port,
          host: "127.0.0.1",
          passConnect: [RECORDED, { agent: "b", hosts: ["api.example.com:443"], rate: 30 }],
        },
      ],
    ]);
  });

  it("records a spec without deny, tunnels or rate as its agent and hosts alone", async () => {
    const { port } = await withSpecs([
      { agent: "c", entries: [{ host: "*.example.org", port: 8443 }] },
    ]).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [
        {
          transport: "proxy",
          tokenless: false,
          port,
          host: "127.0.0.1",
          passConnect: [{ agent: "c", hosts: ["*.example.org:8443"] }],
        },
      ],
    ]);
  });

  it("records a spec's pq beside its agent and hosts, and no pq key for a spec without one", async () => {
    const { port } = await withSpecs([
      { agent: "e", entries: [{ host: "*", port: 443 }], pq: "require" },
      { agent: "f", entries: [{ host: "*", port: 443 }] },
    ]).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [
        {
          transport: "proxy",
          tokenless: false,
          port,
          host: "127.0.0.1",
          passConnect: [
            { agent: "e", hosts: ["*:443"], pq: "require" },
            { agent: "f", hosts: ["*:443"] },
          ],
        },
      ],
    ]);
  });

  it("records a spec handed deny: [] with deny: []", async () => {
    const { port } = await withSpecs([
      { agent: "d", entries: [{ host: "*", port: 443 }], deny: [] },
    ]).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [
        {
          transport: "proxy",
          tokenless: false,
          port,
          host: "127.0.0.1",
          passConnect: [{ agent: "d", hosts: ["*:443"], deny: [] }],
        },
      ],
    ]);
  });

  it("without a spec the start option is today's, with no passConnect key", async () => {
    const { port } = await proxy.listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [{ transport: "proxy", tokenless: false, port, host: "127.0.0.1" }],
    ]);
  });

  it("an unwritable start row, the one that records the spec, undoes the bind", async () => {
    const asked: Parameters<ProxyEngine["auditServerStart"]>[0][] = [];
    const probe = withSpecs([SPEC], {
      ...double.engine,
      auditServerStart: (options) => {
        asked.push(options);
        throw VaultError.vaultLocked();
      },
    });
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      await expectVaultError(() => probe.listenTcp(0, "127.0.0.1"), ErrorCode.VAULT_LOCKED);

      const bound = asked[0]?.port ?? 0;
      expect(bound).toBeGreaterThan(0);
      expect(asked).toStrictEqual([
        {
          transport: "proxy",
          tokenless: false,
          port: bound,
          host: "127.0.0.1",
          passConnect: [RECORDED],
        },
      ]);
      expect(listen).toHaveBeenCalledTimes(1);
      expect((listen.mock.contexts[0] as Server).listening).toBe(false);
    } finally {
      listen.mockRestore();
    }
  });

  it("a trusted uid's start row beside a spec is today's, with no passConnect key (the platform stubbed to linux)", async () => {
    const created = withSpecs([SPEC]);
    const { port } = await created.listenTcp(0, "127.0.0.1");

    onPlatform("linux", () => created.trustPeerUid(1001, "a", ["api-key"]));

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [{ transport: "proxy", tokenless: false, port, host: "127.0.0.1", passConnect: [RECORDED] }],
      [{ transport: "proxy", tokenless: true, consumer: "a", uid: 1001, port, host: "127.0.0.1" }],
    ]);
  });
});

describe("the TCP listener's start row and the proxy's CAs", () => {
  it.each<[string, ProxyCaOptions, ProxyClassicalOptions | undefined, object]>([
    ["a primary CA alone", CA_OPTIONS, undefined, { algorithm: "ML-DSA-65" }],
    [
      "a primary CA on EC P-256",
      { ...p256Ca(), hosts: CA_HOSTS },
      undefined,
      { algorithm: "EC P-256" },
    ],
    [
      "both chains",
      CA_OPTIONS,
      CLASSICAL_OPTIONS,
      {
        algorithm: "ML-DSA-65",
        classical: { algorithm: "EC P-384", agents: ["agent-b", "agent-c"] },
      },
    ],
    [
      "a classical CA that has expired",
      CA_OPTIONS,
      { agents: ["agent-b"], keyAlgorithm: "EC P-384" },
      {
        algorithm: "ML-DSA-65",
        classical: { algorithm: "EC P-384", agents: ["agent-b"], expired: true },
      },
    ],
  ])("the TCP start row carries `proxyCa`: %s", async (_case, ca, classical, proxyCa) => {
    const { port } = await withCa(ca, classical).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [{ transport: "proxy", tokenless: false, port, host: "127.0.0.1", proxyCa }],
    ]);
  });

  it("names the classical chain's algorithm by its own key where the option names another", async () => {
    await withCa(CA_OPTIONS, { ...CLASSICAL_OPTIONS, keyAlgorithm: "ML-DSA-65" }).listenTcp(
      0,
      "127.0.0.1",
    );

    expect(double.auditServerStart.mock.calls[0]?.[0].proxyCa?.classical?.algorithm).toBe(
      "EC P-384",
    );
  });

  it("records the agents handed at the creation, whatever becomes of their caller's list", async () => {
    const agents = ["agent-b"];
    const created = withCa(CA_OPTIONS, { ...CLASSICAL_OPTIONS, agents });
    agents.push("agent-c");
    await created.listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart.mock.calls[0]?.[0].proxyCa?.classical?.agents).toEqual([
      "agent-b",
    ]);
  });

  it("a trusted uid's start row beside both chains is today's, with no proxyCa key (the platform stubbed to linux)", async () => {
    const created = withCa(CA_OPTIONS, CLASSICAL_OPTIONS);
    const { port } = await created.listenTcp(0, "127.0.0.1");

    onPlatform("linux", () => created.trustPeerUid(1001, "a", ["api-key"]));

    expect(double.auditServerStart.mock.calls[1]).toStrictEqual([
      { transport: "proxy", tokenless: true, consumer: "a", uid: 1001, port, host: "127.0.0.1" },
    ]);
  });
});

describe("createEgressProxy and the classical chain it is handed", () => {
  it.each<[string, ProxyCaOptions | undefined, ProxyClassicalOptions, string]>([
    [
      "classical without a CA",
      undefined,
      CLASSICAL_OPTIONS,
      "Egress proxy: classical agents need a proxy CA, and none is given",
    ],
    [
      "beside a primary that is no ML-DSA-65 CA",
      { ...p256Ca(), hosts: CA_HOSTS },
      CLASSICAL_OPTIONS,
      "Egress proxy: a classical chain stands beside an ML-DSA-65 CA alone, not beside one on EC P-256",
    ],
    [
      "an expired one beside a primary that is no ML-DSA-65 CA",
      { ...p256Ca(), hosts: CA_HOSTS },
      { agents: ["agent-b"], keyAlgorithm: "EC P-384" },
      "Egress proxy: a classical chain stands beside an ML-DSA-65 CA alone, not beside one on EC P-256",
    ],
    [
      "no agent",
      CA_OPTIONS,
      { ...CLASSICAL_OPTIONS, agents: [] },
      "Egress proxy: the classical chain names no agent",
    ],
    [
      "one agent twice",
      CA_OPTIONS,
      { ...CLASSICAL_OPTIONS, agents: ["agent-b", "agent-c", "agent-b"] },
      'Egress proxy: agent "agent-b" is named twice for the classical chain',
    ],
    [
      "a classical chain on EC P-256",
      CA_OPTIONS,
      { ...CLASSICAL_OPTIONS, chain: p256Ca() },
      "Egress proxy: a classical chain is an EC P-384 CA's, not one's on EC P-256",
    ],
    [
      "a classical chain on ML-DSA-65",
      CA_OPTIONS,
      { ...CLASSICAL_OPTIONS, chain: { certPem: PRIMARY.certPem, keyPem: PRIMARY.keyPem } },
      "Egress proxy: a classical chain is an EC P-384 CA's, not one's on ML-DSA-65",
    ],
    [
      "a classical chain that ends after its primary",
      CA_OPTIONS,
      { ...CLASSICAL_OPTIONS, chain: classicalEnding(new Date(PRIMARY_END.getTime() + 1_000)) },
      "Egress proxy: the classical CA ends after the CA it stands beside",
    ],
  ])("refused `INVALID_INPUT` at creation: %s", async (_case, ca, classical, message) => {
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      const err = await expectVaultError(
        () => withCa(ca, classical).listenTcp(0, "127.0.0.1"),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message).toBe(message);
      expect(listen).toHaveBeenCalledTimes(0);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    } finally {
      listen.mockRestore();
    }
  });

  it("a classical chain that ends with its primary is taken", async () => {
    const chain = classicalEnding(PRIMARY_END);
    expect(endOf(chain.certPem)).toEqual(PRIMARY_END);

    await withCa(CA_OPTIONS, { ...CLASSICAL_OPTIONS, chain }).listenTcp(0, "127.0.0.1");

    expect(double.auditServerStart).toHaveBeenCalledTimes(1);
  });

  it("a classical chain whose key is another certificate's fails the creation with the signer's own error: nothing listens, no row", async () => {
    const other = createCa({ permittedHosts: CA_HOSTS, validityDays: 1, algorithm: "p-384" });
    const listen = vi.spyOn(Server.prototype, "listen");
    try {
      await expectVaultError(
        () =>
          withCa(CA_OPTIONS, {
            ...CLASSICAL_OPTIONS,
            chain: { certPem: CLASSICAL.certPem, keyPem: other.keyPem },
          }).listenTcp(0, "127.0.0.1"),
        ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
      );

      expect(listen).toHaveBeenCalledTimes(0);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    } finally {
      listen.mockRestore();
    }
  });
});

describe.runIf(process.platform === "win32")("listenSocket on Windows", () => {
  it("is refused INVALID_INPUT (no socket directory mode to rely on)", async () => {
    const err = await expectVaultError(
      () => proxy.listenSocket("C:\\harpoc\\run\\agent\\proxy.sock"),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(
      "Egress proxy socket: not supported on Windows (no socket directory mode to rely on): C:\\harpoc\\run\\agent\\proxy.sock",
    );
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("listenTrustedSocket is refused INVALID_INPUT with listenSocket's text and writes no row", async () => {
    const err = await expectVaultError(
      () =>
        proxy.listenTrustedSocket("C:\\harpoc\\run\\agent1\\proxy-trusted.sock", "agent1", [
          "api-key",
        ]),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(
      "Egress proxy socket: not supported on Windows (no socket directory mode to rely on): C:\\harpoc\\run\\agent1\\proxy-trusted.sock",
    );
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });
});

// The Unix-socket listener exists on POSIX only: Windows has no Unix socket
// directory whose mode is the second factor — the refusal above is its arm.
describe.skipIf(process.platform === "win32")("listenSocket (POSIX)", () => {
  let upstream: UpstreamFixture;
  let dir: string;

  beforeAll(async () => {
    upstream = await startUpstream();
  });

  afterAll(async () => {
    await upstream.close();
  });

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-proxy-sock-"));
  });

  afterEach(() => {
    vi.mocked(chmodSync).mockReset();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("binds mode 0660, writes no row of its own, and brokers like the TCP listener", async () => {
    const path = join(dir, "proxy.sock");
    await proxy.listenSocket(path);

    expect(lstatSync(path).isSocket()).toBe(true);
    expect(statSync(path).mode & 0o777).toBe(0o660);
    // A proxy.sock rides the TCP listener's server.start / server.stop pair.
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);

    upstream.script((req, res) => {
      res.end(`saw ${req.headers.authorization ?? ""}`);
    });
    const reply = await proxyRequest({
      socketPath: path,
      path: `/127.0.0.1:${upstream.port}/user`,
      headers: {
        "proxy-authorization": `Bearer ${TOKENS.use}`,
        authorization: "Bearer harpoc:gh-pat",
      },
    });
    expect(reply.status).toBe(200);
    expectAbsent(reply.raw, SECRET_VALUE);
    expect(reply.body).toBe("saw Bearer [REDACTED]");
    // The socket peer has no address: the caller carries none (a NULL ip_address).
    expect(double.resolveForProxy.mock.calls[0]?.[1]).not.toHaveProperty("remote_address");
  });

  it("refuses a path one byte over this platform's bound (107; darwin 103), naming its length, before anything is created", async () => {
    const bound = maxUnixSocketPathBytes(process.platform);
    const path = join(dir, "x".repeat(bound + 1 - Buffer.byteLength(dir) - 1));
    expect(Buffer.byteLength(path)).toBe(bound + 1);

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(
      `Egress proxy socket: path is ${String(bound + 1)} bytes, over the ${String(bound)} a Unix socket address holds: ${path}`,
    );
    expect(existsSync(path)).toBe(false);
  });

  it("unlinks a stale socket file nothing accepts on, then binds", async () => {
    const path = join(dir, "proxy.sock");
    // A listener SIGKILLed after its bind leaves its socket file behind.
    const child = spawn(
      process.execPath,
      [
        "-e",
        `require("net").createServer().listen(${JSON.stringify(path)}, () => process.kill(process.pid, "SIGKILL"))`,
      ],
      { stdio: "ignore" },
    );
    const deadline = setTimeout(() => child.kill("SIGKILL"), PROXY_CLIENT_TIMEOUT_MS);
    await new Promise<void>((resolve) => child.on("close", () => resolve()));
    clearTimeout(deadline);
    expect(lstatSync(path).isSocket()).toBe(true);

    await proxy.listenSocket(path);
    expect(statSync(path).mode & 0o777).toBe(0o660);
  });

  it("refuses a path another listener accepts on", async () => {
    const path = join(dir, "proxy.sock");
    const other: Server = createServer();
    await new Promise<void>((resolve) => other.listen(path, resolve));
    try {
      const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(`Egress proxy socket: another process is listening on ${path}`);
    } finally {
      await new Promise<void>((resolve) => other.close(() => resolve()));
    }
  });

  it("refuses a path that is a regular file and leaves it untouched", async () => {
    const path = join(dir, "proxy.sock");
    writeFileSync(path, "not a socket");

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(`Egress proxy socket: ${path} exists and is not a socket`);
    expect(readFileSync(path, "utf8")).toBe("not a socket");
  });

  // Root binds whatever the directory's mode: this row needs an unprivileged user.
  it.skipIf(process.getuid?.() === 0)(
    "a bind refused EACCES (a directory it may not write) is INVALID_INPUT naming the path and the errno, never node's text, and creates nothing",
    async () => {
      const locked = join(dir, "locked");
      mkdirSync(locked);
      chmodSync(locked, 0o555);
      const path = join(locked, "proxy.sock");

      const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(`Egress proxy socket: cannot listen on ${path} (EACCES)`);
      expect(err.message).not.toContain("permission denied");
      expect(existsSync(path)).toBe(false);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    },
  );

  it("a bind refused EADDRINUSE (another listener bound the path after the ladder ran) is INVALID_INPUT naming the path, never node's text, and leaves that listener's socket serving past the refused proxy's close()", async () => {
    const path = join(dir, "proxy.sock");
    const other = createEgressProxy({ engine: double.engine });
    try {
      // Both ladders find the path free; the first bind takes it before the second binds.
      const first = other.listenSocket(path);
      const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
      await first;

      expect(err.message).toBe(`Egress proxy socket: another process is listening on ${path}`);
      expect(err.message).not.toContain("address already in use");
      await proxy.close();
      expect(statSync(path).mode & 0o777).toBe(0o660);
      expect(await socketAccepts(path)).toBe(true);
    } finally {
      await other.close();
    }
  });

  it("a path under a regular file (ENOTDIR at the ladder's lstat) is INVALID_INPUT naming the path and the errno, never node's text, and leaves the file", async () => {
    const file = join(dir, "not-a-directory");
    writeFileSync(file, "a file");
    const path = join(file, "proxy.sock");

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(`Egress proxy socket: cannot listen on ${path} (ENOTDIR)`);
    expect(err.message).not.toContain("not a directory");
    expect(readFileSync(file, "utf8")).toBe("a file");
  });

  it("a failed mode change (chmod refused EPERM) is INVALID_INPUT naming the path and the errno, never node's text, and closes the listener and removes its socket", async () => {
    const path = join(dir, "proxy.sock");
    vi.mocked(chmodSync).mockImplementationOnce(() => {
      throw Object.assign(new Error(`EPERM: operation not permitted, chmod '${path}'`), {
        code: "EPERM",
      });
    });

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(`Egress proxy socket: cannot listen on ${path} (EPERM)`);
    expect(err.message).not.toContain("operation not permitted");
    expect(chmodSync).toHaveBeenCalledWith(path, 0o660);
    expect(existsSync(path)).toBe(false);
    expect(await socketAccepts(path)).toBe(false);
  });

  it("close() removes the socket file", async () => {
    const path = join(dir, "proxy.sock");
    await proxy.listenSocket(path);
    await proxy.close();

    expect(vi.mocked(rmSync).mock.calls.filter(([target]) => target === path)).toEqual([
      [path, { force: true }],
    ]);
    expect(existsSync(path)).toBe(false);
  });

  it("a trusted socket's start row beside a spec is today's, with no passConnect key", async () => {
    await withSpecs([SPEC]).listenTrustedSocket(join(dir, "proxy-trusted.sock"), "a", ["api-key"]);

    expect(double.auditServerStart.mock.calls).toStrictEqual([
      [{ transport: "proxy", tokenless: true, consumer: "a" }],
    ]);
  });

  describe("through a spy on Server.prototype.listen", () => {
    let listen: MockInstance<Server["listen"]>;
    let observed: EgressProxy | undefined;

    beforeEach(() => {
      listen = vi.spyOn(Server.prototype, "listen");
    });

    afterEach(async () => {
      listen.mockRestore();
      await observed?.close();
      observed = undefined;
    });

    it("an accept error after the bind is handed to onListenerError once, INTERNAL_ERROR naming the socket path and the errno, never node's text, details.errno", async () => {
      const path = join(dir, "proxy.sock");
      const onListenerError = vi.fn<(err: VaultError) => void>();
      observed = createEgressProxy({ engine: double.engine, onListenerError });
      await observed.listenSocket(path);
      expect(listen).toHaveBeenCalledTimes(1);
      const server = listen.mock.contexts[0] as Server;

      server.emit(
        "error",
        Object.assign(new Error("accept ENOBUFS"), { code: "ENOBUFS", syscall: "accept" }),
      );
      expect(onListenerError).toHaveBeenCalledTimes(1);
      const err = onListenerError.mock.calls[0]?.[0] as VaultError;
      expectAbsent(err.message, "accept ");
      expect(err).toBeInstanceOf(VaultError);
      expect(err.code).toBe(ErrorCode.INTERNAL_ERROR);
      expect(err.message).toBe(`Egress proxy socket: the listener on ${path} failed (ENOBUFS)`);
      expect(err.details).toEqual({ errno: "ENOBUFS" });
    });

    it("a close() between the bind and the mode change is refused INVALID_INPUT as closed: no mode change, no file, nothing accepts", async () => {
      const path = join(dir, "proxy.sock");
      const atBind = closeAtNextBind(listen, proxy);

      const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
      await (
        await atBind
      ).closed;

      expect(err.message).toBe(`Egress proxy socket: the proxy is closed: ${path}`);
      expect(chmodSync).toHaveBeenCalledTimes(0);
      expect(existsSync(path)).toBe(false);
      expect(await socketAccepts(path)).toBe(false);
    });

    it("a close() between a trusted socket's bind and its mode change is refused INVALID_INPUT as closed: no mode change, no file, no row", async () => {
      const path = join(dir, "proxy-trusted.sock");
      const atBind = closeAtNextBind(listen, proxy);

      const err = await expectVaultError(
        () => proxy.listenTrustedSocket(path, "agent1", ["api-key"]),
        ErrorCode.INVALID_INPUT,
      );
      const { closed } = await atBind;
      await closed;

      expect(err.message).toBe(`Egress proxy socket: the proxy is closed: ${path}`);
      expect(chmodSync).toHaveBeenCalledTimes(0);
      expect(existsSync(path)).toBe(false);
      expect(double.auditServerStart).toHaveBeenCalledTimes(0);
    });

    it.each<[string, (path: string) => Promise<void>]>([
      ["listenSocket", (path) => proxy.listenSocket(path)],
      ["listenTrustedSocket", (path) => proxy.listenTrustedSocket(path, "agent1", ["api-key"])],
    ])(
      "%s: a close() after listen() and before its listening tick is refused INVALID_INPUT as closed: no mode change, no file, nothing accepts, no row",
      async (_method, listenOn) => {
        const path = join(dir, "proxy.sock");
        const beforeTick = closeBeforeListening(listen, proxy);

        const err = await expectVaultError(() => listenOn(path), ErrorCode.INVALID_INPUT);
        await (
          await beforeTick
        ).closed;

        expect(err.message).toBe(`Egress proxy socket: the proxy is closed: ${path}`);
        expect(chmodSync).toHaveBeenCalledTimes(0);
        expect(existsSync(path)).toBe(false);
        expect(await socketAccepts(path)).toBe(false);
        expect(double.auditServerStart).toHaveBeenCalledTimes(0);
      },
    );
  });
});

// The Unix sockets' own rows above run on POSIX alone; a named pipe takes the same path there.
describe.runIf(process.platform === "win32")(
  "a path closed before its listening tick (a named pipe, the platform stubbed to linux)",
  () => {
    let listen: MockInstance<Server["listen"]>;

    beforeEach(() => {
      stubPlatform("linux");
      listen = vi.spyOn(Server.prototype, "listen");
      vi.mocked(chmodSync).mockClear();
    });

    afterEach(() => {
      listen.mockRestore();
      stubPlatform(REAL_PLATFORM);
    });

    it.each<[string, (path: string) => Promise<void>]>([
      ["listenSocket", (path) => proxy.listenSocket(path)],
      ["listenTrustedSocket", (path) => proxy.listenTrustedSocket(path, "agent1", ["api-key"])],
    ])(
      "%s is refused INVALID_INPUT as closed: no mode change, nothing accepts, no row",
      async (_method, listenOn) => {
        const path = `\\\\.\\pipe\\harpoc-proxy-listen-${randomBytes(8).toString("hex")}`;
        const beforeTick = closeBeforeListening(listen, proxy);

        const err = await expectVaultError(() => listenOn(path), ErrorCode.INVALID_INPUT);
        const { closed, server } = await beforeTick;
        await closed;

        expect(err.message).toBe(`Egress proxy socket: the proxy is closed: ${path}`);
        expect(server.listening).toBe(false);
        expect(chmodSync).toHaveBeenCalledTimes(0);
        expect(await socketAccepts(path)).toBe(false);
        expect(double.auditServerStart).toHaveBeenCalledTimes(0);
      },
    );
  },
);

describe("listenSocket on a closed proxy (the platform stubbed to linux)", () => {
  const path = "/run/harpoc/agent/proxy.sock";
  let listen: MockInstance<Server["listen"]>;

  beforeEach(() => {
    stubPlatform("linux");
    vi.mocked(prepareUnixSocketPath).mockClear();
    listen = vi.spyOn(Server.prototype, "listen");
  });

  afterEach(() => {
    listen.mockRestore();
    stubPlatform(REAL_PLATFORM);
    vi.mocked(prepareUnixSocketPath).mockReset();
  });

  it("after close() is refused INVALID_INPUT as closed before its ladder: the ladder not entered, nothing bound, no row", async () => {
    vi.mocked(prepareUnixSocketPath).mockResolvedValueOnce(undefined);
    await proxy.close();

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe(`Egress proxy socket: the proxy is closed: ${path}`);
    expect(prepareUnixSocketPath).toHaveBeenCalledTimes(0);
    expect(listen).toHaveBeenCalledTimes(0);
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("a close() while its ladder runs is refused INVALID_INPUT as closed before the bind: nothing bound, no row", async () => {
    let ladderEnds: () => void = () => undefined;
    vi.mocked(prepareUnixSocketPath).mockReturnValueOnce(
      new Promise<void>((resolve) => {
        ladderEnds = resolve;
      }),
    );
    const refused = expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expect(prepareUnixSocketPath).toHaveBeenCalledTimes(1);
    await proxy.close();
    ladderEnds();

    const err = await refused;

    expect(err.message).toBe(`Egress proxy socket: the proxy is closed: ${path}`);
    expect(listen).toHaveBeenCalledTimes(0);
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });
});

describe("listenSocket: a thrown value with no code", () => {
  afterEach(() => {
    stubPlatform(REAL_PLATFORM);
    vi.mocked(prepareUnixSocketPath).mockReset();
  });

  it("a ladder that rejects with null is INVALID_INPUT naming the path (unknown error), the ladder called with the path and the label, and nothing is recorded (the platform stubbed to linux)", async () => {
    stubPlatform("linux");
    const path = "/run/harpoc/agent/proxy.sock";
    vi.mocked(prepareUnixSocketPath).mockRejectedValueOnce(null);

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(`Egress proxy socket: cannot listen on ${path} (unknown error)`);
    expect(prepareUnixSocketPath).toHaveBeenLastCalledWith(path, "Egress proxy socket");
    expect(double.auditServerStart).toHaveBeenCalledTimes(0);
  });

  it("a ladder that rejects with a code off the list is INVALID_INPUT naming the path (unknown error), the code nowhere (the platform stubbed to linux)", async () => {
    stubPlatform("linux");
    const path = "/run/harpoc/agent/proxy.sock";
    vi.mocked(prepareUnixSocketPath).mockRejectedValueOnce(
      Object.assign(new Error(MARKER), { code: MARKER }),
    );

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(`Egress proxy socket: cannot listen on ${path} (unknown error)`);
    expect(err.details).toBeUndefined();
    expect(err.cause).toBeUndefined();
  });

  it("a ladder error whose code getter throws is INVALID_INPUT naming the path (unknown error), never the getter's error (the platform stubbed to linux)", async () => {
    stubPlatform("linux");
    const path = "/run/harpoc/agent/proxy.sock";
    vi.mocked(prepareUnixSocketPath).mockRejectedValueOnce(
      Object.defineProperty(new Error(), "code", {
        get() {
          throw new Error(MARKER);
        },
      }),
    );

    const err = await expectVaultError(() => proxy.listenSocket(path), ErrorCode.INVALID_INPUT);
    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(`Egress proxy socket: cannot listen on ${path} (unknown error)`);
    expect(err.details).toBeUndefined();
    expect(err.cause).toBeUndefined();
  });
});

describe("a trusted socket's start row that throws (the platform stubbed to linux, the ladder, the bind and the mode change stood in)", () => {
  const path = "/run/harpoc/agent1/proxy-trusted.sock";
  let listen: MockInstance<Server["listen"]>;

  beforeEach(() => {
    listen = vi.spyOn(Server.prototype, "listen");
  });

  afterEach(() => {
    stubPlatform(REAL_PLATFORM);
    vi.mocked(prepareUnixSocketPath).mockReset();
    vi.mocked(chmodSync).mockReset();
    vi.mocked(rmSync).mockReset();
    listen.mockRestore();
  });

  function standInTheStart(): void {
    stubPlatform("linux");
    vi.mocked(prepareUnixSocketPath).mockResolvedValueOnce(undefined);
    // A bind that binds nothing, so the row runs on every platform.
    listen.mockImplementationOnce(function (this: Server, ...args: unknown[]) {
      const listening = args.pop() as () => void;
      process.nextTick(listening);
      return this;
    });
    // Nothing is bound at the path: the mode change and the removal are stood in.
    vi.mocked(chmodSync).mockImplementationOnce(() => undefined);
    vi.mocked(rmSync).mockImplementationOnce(() => undefined);
  }

  it("a VaultError the start row throws is the rejection itself, never wrapped: the file's removal asked for", async () => {
    standInTheStart();
    const locked = VaultError.vaultLocked();
    double.auditServerStart.mockImplementationOnce(() => {
      throw locked;
    });

    const err = await expectVaultError(
      () => proxy.listenTrustedSocket(path, "agent1", ["api-key"]),
      ErrorCode.VAULT_LOCKED,
    );
    expect(err).toBe(locked);
    expect(chmodSync).toHaveBeenCalledWith(path, 0o660);
    expect(rmSync).toHaveBeenCalledWith(path, { force: true });
    expect(double.auditServerStart).toHaveBeenCalledTimes(1);
  });

  it.each<[string, () => Error, { errno: string } | undefined, string]>([
    ["without a code", () => new Error(MARKER), undefined, "unknown error"],
    [
      "with node's code EIO",
      () => Object.assign(new Error(MARKER), { code: "EIO" }),
      { errno: "EIO" },
      "EIO",
    ],
  ])(
    "an error %s is INTERNAL_ERROR naming the path, never cannot listen nor its text: the file's removal asked for",
    async (_label, thrown, details, word) => {
      standInTheStart();
      double.auditServerStart.mockImplementationOnce(() => {
        throw thrown();
      });

      const err = await expectVaultError(
        () => proxy.listenTrustedSocket(path, "agent1", ["api-key"]),
        ErrorCode.INTERNAL_ERROR,
      );
      expectAbsent(err.message, MARKER, "the message");
      expect(err.message).toBe(
        `Egress proxy socket: the start on ${path} could not be recorded (${word})`,
      );
      expect(err.details).toEqual(details);
      expect(chmodSync).toHaveBeenCalledWith(path, 0o660);
      expect(rmSync).toHaveBeenCalledWith(path, { force: true });
      expect(double.auditServerStart).toHaveBeenCalledTimes(1);
      expect(double.auditServerStart).toHaveBeenCalledWith({
        transport: "proxy",
        tokenless: true,
        consumer: "agent1",
      });
    },
  );
});
