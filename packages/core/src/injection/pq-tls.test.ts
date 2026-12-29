import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createSecureServer } from "node:http2";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { Socket, createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server } from "node:net";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import {
  TLSSocket,
  createServer as createTlsServer,
  createSecureContext,
  connect as tlsConnect,
} from "node:tls";
import type { ConnectionOptions, TlsOptions } from "node:tls";
import { inspect } from "node:util";
import { ErrorCode, VaultError, isPqHandshakeRefusal } from "@harpoc/shared";
import {
  KEY_INFO_ANSWERS,
  expectAbsent,
  expectVaultError,
  onKeyExchange,
  pqPeerOptions,
  pqPeerRows,
  startPqHttpsServer,
  startServerWithoutTls13,
} from "@harpoc/test-utils";
import type { PqHttpsServer, PqPeer } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import { Agent, WebSocket, buildConnector, request, fetch as undiciFetch } from "undici";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  FIXTURE_CERT_PEM as CERT,
  FIXTURE_KEY_PEM as KEY,
  FIXTURE_NAME,
  startDbTlsServer,
} from "./__fixtures__/db-tls-servers.js";
import {
  TlsWitness,
  assertPqGroup,
  pqRefusalIn,
  pqSecureContext,
  pqTlsOptions,
  vaultConnector,
} from "./pq-tls.js";

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

vi.mock("undici", async (importOriginal) => {
  const actual = await importOriginal<typeof import("undici")>();
  return { ...actual, buildConnector: vi.fn(actual.buildConnector) };
});

const GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768";
const TRUSTED = { ca: CERT, servername: FIXTURE_NAME };
const REQUIRED = { pqKeyExchange: true };

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.mocked(buildConnector).mockReset();
});

async function httpsPeer(peer: PqPeer): Promise<PqHttpsServer> {
  const server = await startPqHttpsServer(peer, { cert: CERT, key: KEY });
  closers.push(server.close);
  return server;
}

const REMOVE = { recursive: true, force: true, maxRetries: 5, retryDelay: 100 };

/** Listens on loopback, or at `path`, until the row ends; its sockets go with it. */
async function listening(server: Server, path?: string): Promise<number> {
  const sockets = new Set<Socket>();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
  });
  closers.push(
    () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  );
  await new Promise<void>((resolve) => {
    if (path === undefined) server.listen(0, "127.0.0.1", resolve);
    else server.listen(path, resolve);
  });
  return path === undefined ? (server.address() as AddressInfo).port : 0;
}

/** A path a server can listen at: a named pipe on win32, else a socket in a directory of the row's own. */
function freeSocketPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "hpq-"));
  closers.push(() => Promise.resolve(rmSync(dir, REMOVE)));
  return process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}` : join(dir, "s");
}

async function through<T>(
  connect: buildConnector.connector,
  call: (dispatcher: Agent) => Promise<T>,
): Promise<T> {
  const dispatcher = new Agent({ connect });
  try {
    return await call(dispatcher);
  } finally {
    await dispatcher.destroy();
  }
}

const requestStatus = (connect: buildConnector.connector, url: string): Promise<number> =>
  through(connect, async (dispatcher) => {
    const { statusCode, body } = await request(url, { dispatcher });
    await body.dump();
    return statusCode;
  });

/** One dial of the connector as undici makes it, its answer and what the call itself returned. */
function dial(
  connect: buildConnector.connector,
  port: number,
  extra: object = {},
): { returned: unknown; answer: Promise<{ error: Error | null; socket: TLSSocket | null }> } {
  let returned: unknown;
  const answer = new Promise<{ error: Error | null; socket: TLSSocket | null }>((resolve) => {
    const call = { hostname: "127.0.0.1", host: "127.0.0.1", protocol: "https:", ...extra };
    returned = connect({ ...call, port: String(port) }, (error, socket) =>
      resolve({ error, socket: socket as TLSSocket | null }),
    );
  });
  return { returned, answer };
}

async function connected(connect: buildConnector.connector, port: number): Promise<TLSSocket> {
  const { error, socket } = await dial(connect, port).answer;
  expect(error).toBe(null);
  closers.push(() => Promise.resolve(socket?.destroy()));
  return socket as TLSSocket;
}

/** The session a full handshake leaves the client with, held so that a later dial resumes it. */
async function sessionOf(port: number): Promise<Buffer> {
  const socket = tlsConnect({ host: "127.0.0.1", port, ...TRUSTED });
  try {
    const [[session]] = (await Promise.all([
      once(socket, "session"),
      once(socket, "secureConnect"),
    ])) as [[Buffer], unknown];
    return session;
  } finally {
    socket.destroy();
  }
}

const tlsPeer = (options: TlsOptions): Promise<number> =>
  listening(
    createTlsServer({ cert: CERT, key: KEY, ...options }, (socket) => {
      socket.on("error", () => undefined);
    }),
  );

const socketNaming = (version: string, info: unknown, reused = false): TLSSocket =>
  ({
    getProtocol: () => version,
    getEphemeralKeyInfo: () => info,
    isSessionReused: () => reused,
  }) as unknown as TLSSocket;

describe("the pair", () => {
  it("the pair is the hybrid list and TLS 1.3", () => {
    expect(pqTlsOptions()).toEqual({ ecdhCurve: GROUPS, minVersion: "TLSv1.3" });
  });

  it.each([
    ["pqTlsOptions", () => pqTlsOptions()],
    ["pqSecureContext", () => pqSecureContext(CERT)],
    ["vaultConnector", () => vaultConnector(TRUSTED, { pqKeyExchange: true })],
  ])("a Node without the groups is one fixed refusal: %s", async (_name, make) => {
    const thrownText = "Failed to set ECDH curve";
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error(thrownText), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    const refusal = await expectVaultError(make, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

    expectAbsent(inspect(refusal), thrownText);
    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("node").message);
  });
});

describe.each([
  ["pqTlsOptions", (): ConnectionOptions => ({ ca: CERT, ...pqTlsOptions() })],
  ["pqSecureContext", (): ConnectionOptions => ({ secureContext: pqSecureContext(CERT) })],
])("node:https on %s, its failure read by pqRefusalIn", (_name, options) => {
  pqPeerRows({
    start: httpsPeer,
    use: async ({ port }) => {
      const sent = httpsRequest({
        host: "127.0.0.1",
        port,
        servername: FIXTURE_NAME,
        agent: false,
        ...options(),
      });
      try {
        const answered = once(sent, "response");
        sent.end();
        await answered;
      } catch (err) {
        throw pqRefusalIn(err, REQUIRED) ?? err;
      } finally {
        sent.destroy();
      }
    },
    reached: (server) => server.requests,
    agreed: (server) => server.agreed,
    stop: (server) => server.close(),
  });
});

describe("assertPqGroup", () => {
  it("comes to what the table shared with the SDK's judgement says of each answer", () => {
    const judged = KEY_INFO_ANSWERS.map(({ what, info }) => {
      try {
        assertPqGroup(socketNaming("TLSv1.3", info));
        return { what, agreed: true };
      } catch {
        return { what, agreed: false };
      }
    });
    expect(judged).toEqual(KEY_INFO_ANSWERS.map(({ what, agreed }) => ({ what, agreed })));
  });

  it("assertPqGroup takes the three names on TLS 1.3 and refuses `X25519`, `{}`, `null` and TLS 1.2", async () => {
    for (const name of GROUPS.split(":")) {
      assertPqGroup(socketNaming("TLSv1.3", { type: "TLSGroup", name }));
      assertPqGroup(socketNaming("TLSv1.3", { type: "TLSGroup", name }, true));
    }
    const refused = [
      socketNaming("TLSv1.3", { type: "ECDH", name: "X25519", size: 253 }),
      socketNaming("TLSv1.3", { type: "TLSGroup", name: "x25519mlkem768" }),
      socketNaming("TLSv1.3", {}),
      socketNaming("TLSv1.3", null),
      socketNaming("TLSv1.2", { type: "TLSGroup", name: "X25519MLKEM768" }),
    ];
    for (const socket of refused) {
      const refusal = await expectVaultError(
        () => assertPqGroup(socket),
        ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
      );
      expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("refused").message);
    }
  });

  it("refuses a socket that has no TLS and one that is already destroyed", async () => {
    const plain = new Socket() as TLSSocket;
    const destroyed = new TLSSocket(new Socket());
    destroyed.destroy();
    for (const socket of [plain, destroyed]) {
      await expectVaultError(() => assertPqGroup(socket), ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    }
  });
});

const RECORD_LAYER = {
  win32: "openssl\\ssl\\record\\rec_layer_s3.c:918",
  linux: "../deps/openssl/openssl/ssl/record/rec_layer_s3.c:918",
};
const STATE_MACHINE = {
  win32: "openssl\\ssl\\statem\\statem_lib.c:2407",
  linux: "../deps/openssl/openssl/ssl/statem/statem_lib.c:2407",
};
const HANDSHAKE_FAILURE = {
  code: "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
  reason: "ssl/tls alert handshake failure",
  text: "0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure",
  source: RECORD_LAYER,
  end: ":SSL alert number 40\n",
};
const PROTOCOL_VERSION = {
  code: "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
  reason: "tlsv1 alert protocol version",
  text: "0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version",
  source: RECORD_LAYER,
  end: ":SSL alert number 70\n",
};
const UNSUPPORTED_PROTOCOL = {
  code: "ERR_SSL_UNSUPPORTED_PROTOCOL",
  reason: "unsupported protocol",
  text: "0A000102:SSL routines:ssl_choose_client_version:unsupported protocol",
  source: STATE_MACHINE,
  end: ":\n",
};

const errorWith = (fields: object, message: string, cause?: unknown): Error =>
  Object.assign(new Error(message, cause === undefined ? undefined : { cause }), fields);

/**
 * The error objects by client, of the two alerts as docs/e2e/evidence/2026-12-26-key-exchange-5dc58c1.txt
 * has them, of a server that knows no TLS 1.3 as measured alike on 2026-12-27.
 */
function measured(
  refusal: typeof HANDSHAKE_FAILURE,
  platform: "win32" | "linux",
): Record<string, Error> {
  const { code, reason } = refusal;
  const text = `<thread>:error:${refusal.text}:${refusal.source[platform]}${refusal.end}`;
  const library = "SSL routines";
  const plain = (): Error => errorWith({ library, reason, code }, text);
  const written = (): Error =>
    errorWith({ errno: -4046, code: "EPROTO", syscall: "write" }, `write EPROTO ${text}`);
  return {
    "tls.connect": plain(),
    "tls.connect, a write pending": written(),
    "https.request": written(),
    "undici fetch": new TypeError("fetch failed", { cause: plain() }),
    "undici request": plain(),
    pg: written(),
    mysql2: errorWith({ library, reason, code: "HANDSHAKE_SSL_ERROR", fatal: true }, text),
    redis: plain(),
    mongodb: errorWith(
      { name: "MongoServerSelectionError", reason: {} },
      text,
      errorWith({ name: "MongoNetworkError" }, text, plain()),
    ),
  };
}

describe("the closed list", () => {
  it.each([
    ["alert 40", HANDSHAKE_FAILURE],
    ["alert 70", PROTOCOL_VERSION],
    ["an older version answered", UNSUPPORTED_PROTOCOL],
  ])("the closed list: each measured refusal is one, %s", (_name, refused) => {
    for (const platform of ["win32", "linux"] as const) {
      for (const [client, failure] of Object.entries(measured(refused, platform))) {
        const refusal = pqRefusalIn(failure, REQUIRED);
        expect(refusal?.code, `${platform}, ${client}`).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
        expect(refusal?.message).toBe(VaultError.pqKeyExchangeRequired("refused").message);
      }
    }
  });

  it("the closed list: every other failure is none", () => {
    const wrongVersion =
      "<thread>:error:0A00010B:SSL routines:tls_validate_record_header:wrong version number:openssl\\ssl\\record\\methods\\tlsany_meth.c:78:\n";
    const others: Record<string, unknown> = {
      "a peer without TLS": errorWith({ code: "ERR_SSL_WRONG_VERSION_NUMBER" }, wrongVersion),
      "an expired certificate": errorWith({ code: "CERT_HAS_EXPIRED" }, "certificate has expired"),
      "a reset": errorWith({ code: "ECONNRESET" }, "read ECONNRESET"),
      "EPROTO without an alert": errorWith({ code: "EPROTO" }, `write EPROTO ${wrongVersion}`),
      "EPROTO of another refused hello": errorWith(
        { code: "EPROTO" },
        `write EPROTO <thread>:error:0A000152:SSL routines:final_renegotiate:unsafe legacy renegotiation disabled:${STATE_MACHINE.linux}:\n`,
      ),
      "mysql2, a certificate": errorWith(
        { code: "HANDSHAKE_SSL_ERROR" },
        "self-signed certificate in certificate chain",
      ),
      "undici's WebSocket event": new TypeError(""),
      "another vault error": VaultError.vaultLocked(),
      "no error": undefined,
      "a text": "SSL alert number 40",
    };
    for (const [name, failure] of Object.entries(others)) {
      expect(isPqHandshakeRefusal(failure), name).toBe(false);
      expect(pqRefusalIn(failure, REQUIRED), name).toBe(undefined);
      const wrapped = new TypeError("fetch failed", { cause: failure });
      expect(pqRefusalIn(wrapped, REQUIRED), name).toBe(undefined);
    }
  });

  it("walks three causes and no further, and ends on a cause that is its own error or throws", () => {
    const refusal = measured(PROTOCOL_VERSION, "linux").redis;
    const under = (causes: number): unknown => {
      let failure: unknown = refusal;
      for (let i = 0; i < causes; i += 1) failure = new Error("wrapped", { cause: failure });
      return failure;
    };
    expect(pqRefusalIn(under(3), REQUIRED)?.code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    expect(pqRefusalIn(under(4), REQUIRED)).toBe(undefined);

    const own: { cause?: unknown } = new Error("round");
    own.cause = own;
    expect(pqRefusalIn(own, REQUIRED)).toBe(undefined);
    const throwing = Object.defineProperty(new Error("x"), "cause", {
      get: () => {
        throw new Error("no cause");
      },
    });
    expect(pqRefusalIn(throwing, REQUIRED)).toBe(undefined);
  });

  it("without a requirement there is none, and nothing is thrown", () => {
    const refused = measured(PROTOCOL_VERSION, "linux").redis;
    const untyped = pqRefusalIn as (err: unknown, use?: unknown) => VaultError | undefined;
    expect(untyped(refused, { pqKeyExchange: true })?.code).toBe(
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    for (const use of [undefined, null, {}, { pqKeyExchange: false }, true]) {
      expect(untyped(refused, use), inspect(use)).toBe(undefined);
    }
  });

  it("answers the vault's own refusal itself, its reason kept", () => {
    const own = VaultError.pqKeyExchangeRequired("node");
    expect(pqRefusalIn(own, REQUIRED)).toBe(own);
    expect(pqRefusalIn(new TypeError("fetch failed", { cause: own }), REQUIRED)).toBe(own);
  });
});

describe("TlsWitness", () => {
  const FULL = { type: "ECDH", name: "X25519", size: 253 };

  it("two full handshakes that differ in the case of the group's name agree, the first spelling kept", () => {
    const witness = new TlsWitness();
    witness.note(socketNaming("TLSv1.3", FULL));
    witness.note(socketNaming("TLSv1.3", { type: "TLSGroup", name: "x25519" }));
    expect(witness.facts()).toEqual({ tls_version: "TLSv1.3", tls_group: "X25519" });
  });

  it("two handshakes that differ in the group, or in having one, name nothing, whatever follows", () => {
    for (const other of [{ type: "ECDH", name: "prime256v1", size: 256 }, {}, null]) {
      const witness = new TlsWitness();
      witness.note(socketNaming("TLSv1.2", FULL));
      witness.note(socketNaming("TLSv1.2", other));
      expect(witness.facts()).toEqual({});
      witness.note(socketNaming("TLSv1.2", FULL));
      expect(witness.facts()).toEqual({});
    }
  });

  it("a connection without TLS beside one with it names nothing", () => {
    for (const order of [0, 1]) {
      const sockets = [socketNaming("TLSv1.3", FULL), new Socket()];
      if (order === 1) sockets.reverse();
      const witness = new TlsWitness();
      for (const socket of sockets) witness.note(socket);
      expect(witness.facts()).toEqual({});
    }
  });

  it("a group's name that is no plain word is left out, the version kept", () => {
    for (const name of ["", "X25519 (peer)", "X25519\n", "g".repeat(65), 25519]) {
      const witness = new TlsWitness();
      witness.note(socketNaming("TLSv1.3", { type: "TLSGroup", name }));
      expect(witness.facts()).toEqual({ tls_version: "TLSv1.3" });
    }
    const longest = new TlsWitness();
    longest.note(socketNaming("TLSv1.3", { type: "TLSGroup", name: "g".repeat(64) }));
    expect(longest.facts()).toEqual({ tls_version: "TLSv1.3", tls_group: "g".repeat(64) });
  });

  it("nothing noted is no fact and no refusal, and an older version is none", () => {
    const witness = new TlsWitness();
    expect(witness.facts()).toEqual({});
    expect(witness.refusal()).toBe(undefined);
    witness.note(socketNaming("TLSv1.1", FULL));
    expect(witness.facts()).toEqual({});
  });
});

describe("vaultConnector under the requirement", () => {
  const required = (witness?: TlsWitness): buildConnector.connector =>
    vaultConnector(TRUSTED, { pqKeyExchange: true, witness });

  pqPeerRows({
    start: httpsPeer,
    use: ({ port }) => requestStatus(required(), `https://127.0.0.1:${port}/`),
    reached: (server) => server.requests,
    agreed: (server) => server.agreed,
    stop: (server) => server.close(),
  });

  it("a truthy requirement of an untyped caller is enforced and labelled alike", async () => {
    const server = await httpsPeer("classical-tls13");
    const use = { pqKeyExchange: 1 } as unknown as { pqKeyExchange: boolean };
    const refused = VaultError.pqKeyExchangeRequired("refused").message;

    const { error } = await dial(vaultConnector(TRUSTED, use), server.port).answer;
    expect((error as VaultError).code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    expect((error as VaultError).message).toBe(refused);
    expect(server.agreed).toBe(0);

    const failure = measured(HANDSHAKE_FAILURE, "linux")["tls.connect"];
    expect(pqRefusalIn(failure, use)?.message).toBe(refused);
  });

  it("undici's fetch carries the refusal as its cause", async () => {
    const { port } = await httpsPeer("tls12");
    const failed: unknown = await through(required(), (dispatcher) =>
      undiciFetch(`https://127.0.0.1:${port}/`, { dispatcher }).catch((err: unknown) => err),
    );
    const cause = (failed as Error).cause;
    expect(cause).toBeInstanceOf(VaultError);
    expect((cause as VaultError).code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    expect(pqRefusalIn(failed, REQUIRED)).toBe(cause);
  });

  it("a WebSocket's refusal, which undici hides, stands in the witness", async () => {
    const { port } = await httpsPeer("classical-tls13");
    const witness = new TlsWitness();
    const event = await through(required(witness), async (dispatcher) => {
      const ws = new WebSocket(`wss://127.0.0.1:${port}/`, { dispatcher });
      return new Promise<unknown>((resolve) => ws.addEventListener("error", resolve));
    });
    expect(pqRefusalIn((event as { error?: unknown }).error, REQUIRED)).toBe(undefined);
    expect(witness.refusal()?.code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    expect(witness.facts()).toEqual({});
  });

  it("an http: origin is refused before a dial", async () => {
    let dialled = 0;
    const server = createHttpServer((_req, res) => res.end());
    server.on("connection", () => (dialled += 1));
    const port = await listening(server);
    const witness = new TlsWitness();

    const refusal = await expectVaultError(
      () => requestStatus(required(witness), `http://127.0.0.1:${port}/`),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
    expect(witness.refusal()).toBe(refusal);
    expect(dialled).toBe(0);
  });

  it.each(["a full", "a resumed"])(
    "%s classical handshake that got past the pair is refused by its group, the socket destroyed",
    async (kind) => {
      const server = await httpsPeer("classical-tls13");
      const session = kind === "a resumed" ? await sessionOf(server.port) : undefined;
      const witness = new TlsWitness();
      const { buildConnector: undicis } = await vi.importActual<typeof import("undici")>("undici");
      // As a release of undici would do it that no longer hands the two options on.
      vi.mocked(buildConnector).mockImplementation((options) =>
        undicis({ ...options, ecdhCurve: undefined, minVersion: undefined }),
      );
      const lost = vaultConnector(
        { ...TRUSTED, ...(session ? { session } : {}) },
        { pqKeyExchange: true, witness },
      );

      const before = server.agreed;
      let reused: boolean | undefined;
      const { returned, answer } = dial(lost, server.port);
      const dialled = returned as TLSSocket;
      dialled.prependOnceListener("secureConnect", () => (reused = dialled.isSessionReused()));
      const { error, socket } = await answer;

      expect((error as VaultError).code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(socket).toBe(null);
      expect(dialled.destroyed).toBe(true);
      expect(reused).toBe(kind === "a resumed");
      expect(witness.refusal()).toBe(error);
      expect(witness.facts()).toEqual({ tls_version: "TLSv1.3", tls_group: "X25519" });
      expect(server.agreed - before).toBe(1);
      expect(server.requests).toBe(0);
    },
  );

  it.each(["classical-tls13", "tls12"] as const)(
    "%s at a socketPath is refused, no key exchange agreed to",
    async (peer) => {
      const socketPath = freeSocketPath();
      const server = createHttpsServer({ cert: CERT, key: KEY, ...pqPeerOptions(peer) });
      let agreed = 0;
      onKeyExchange(server, () => (agreed += 1));
      await listening(server, socketPath);
      for (const extra of [{}, { allowH2: false }]) {
        const { error } = await dial(required(), 0, { socketPath, ...extra }).answer;
        expect((error as VaultError).code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
        expect(agreed).toBe(0);
      }
    },
  );

  it("a resumed hybrid session is judged by the same name and served", async () => {
    const { port } = await httpsPeer("hybrid-only");
    const session = await sessionOf(port);
    const witness = new TlsWitness();
    const use = { pqKeyExchange: true, witness };

    const full = await connected(vaultConnector(TRUSTED, use), port);
    const resumed = await connected(vaultConnector({ ...TRUSTED, session }, use), port);

    expect([full.isSessionReused(), resumed.isSessionReused()]).toEqual([false, true]);
    expect(witness.facts()).toEqual({ tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" });
    expect(witness.refusal()).toBe(undefined);
  });

  it("a server that knows no TLS 1.3 is a refusal, nothing reached it beyond the hello", async () => {
    const server = await startServerWithoutTls13();
    closers.push(server.close);
    const witness = new TlsWitness();

    const refusal = await expectVaultError(
      () => requestStatus(required(witness), `https://127.0.0.1:${server.port}/`),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("refused").message);
    expect(witness.refusal()).toBe(refusal);
    expect(server.hellos).toBe(1);
    const protocolVersionAlert = Buffer.from([0x15, 3, 3, 0, 2, 2, 70]);
    expect(await Promise.all(server.afterHello)).toEqual([protocolVersionAlert]);
  });

  it("a server that knows no TLS 1.3 is a refusal where a waiting write hides OpenSSL's code", async () => {
    const server = await startServerWithoutTls13();
    closers.push(server.close);
    const options = { host: "127.0.0.1", port: server.port, agent: false };
    const sent = httpsRequest({ ...options, ...pqTlsOptions() });
    const failed = once(sent, "error");
    sent.end();
    const [written] = (await failed) as [Error];
    expect((written as { code?: unknown }).code).toBe("EPROTO");
    expect(pqRefusalIn(written, REQUIRED)?.code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
  });

  it("an alert 71 is no refusal", async () => {
    const insufficientSecurity = Buffer.from([0x15, 3, 3, 0, 2, 2, 71]);
    const port = await listening(
      createTcpServer((socket) => socket.once("data", () => socket.end(insufficientSecurity))),
    );
    const witness = new TlsWitness();

    const { error } = await dial(required(witness), port).answer;
    expect((error as { code?: unknown }).code).toBe("ERR_SSL_TLSV1_ALERT_INSUFFICIENT_SECURITY");
    expect(witness.refusal()).toBe(undefined);

    const sent = httpsRequest({ host: "127.0.0.1", port, agent: false, ...pqTlsOptions() });
    const failed = once(sent, "error");
    sent.end();
    const [written] = (await failed) as [Error];
    expect((written as { code?: unknown }).code).toBe("EPROTO");
    expect(pqRefusalIn(written, REQUIRED)).toBe(undefined);
  });

  it("a bad certificate, a dead port, a peer without TLS and a reset keep their own errors", async () => {
    const { port } = await httpsPeer("hybrid-only");
    const answering = (answer: (socket: Socket) => unknown): Promise<number> =>
      listening(createTcpServer((socket) => socket.once("data", () => answer(socket))));
    const witness = new TlsWitness();
    const use = { pqKeyExchange: true, witness };
    const untrusting = vaultConnector({ servername: FIXTURE_NAME }, use);
    const misnamed = vaultConnector({ ca: CERT, servername: "other.example.com" }, use);
    const codeOf = async (connect: buildConnector.connector, at: number): Promise<unknown> =>
      ((await dial(connect, at).answer).error as { code?: unknown }).code;

    expect(await codeOf(untrusting, port)).toBe("DEPTH_ZERO_SELF_SIGNED_CERT");
    expect(await codeOf(misnamed, port)).toBe("ERR_TLS_CERT_ALTNAME_INVALID");
    expect(await codeOf(required(witness), await deadPort())).toBe("ECONNREFUSED");
    const plain = await answering((socket) => socket.end("HTTP/1.1 400 Bad Request\r\n\r\n"));
    expect(await codeOf(required(witness), plain)).toBe("ERR_SSL_WRONG_VERSION_NUMBER");
    const reset = await answering((socket) => socket.resetAndDestroy());
    expect(await codeOf(required(witness), reset)).toBe("ECONNRESET");
    expect(witness.refusal()).toBe(undefined);
  });
});

describe("vaultConnector without the requirement", () => {
  const observed = (witness: TlsWitness): buildConnector.connector =>
    vaultConnector(TRUSTED, { pqKeyExchange: false, witness });

  const NEGOTIATED = [
    ["classical-tls13", { tls_version: "TLSv1.3", tls_group: "X25519" }],
    ["tls12", { tls_version: "TLSv1.2", tls_group: "X25519" }],
    ["hybrid-only", { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" }],
  ] as const;

  it.each(NEGOTIATED)("%s is served and the witness names what it was", async (peer, facts) => {
    const server = await httpsPeer(peer);
    const witness = new TlsWitness();
    expect(await requestStatus(observed(witness), `https://127.0.0.1:${server.port}/`)).toBe(200);
    expect(server.agreed).toBe(1);
    expect(server.requests).toBe(1);
    expect(witness.facts()).toEqual(facts);
    expect(witness.refusal()).toBe(undefined);
  });

  it.each(NEGOTIATED)(
    "a database server started as %s negotiates the same",
    async (peer, facts) => {
      const server = await startDbTlsServer("redis", peer);
      closers.push(server.close);
      const witness = new TlsWitness();
      await connected(observed(witness), server.port);
      expect(server.agreed).toBe(1);
      expect(witness.facts()).toEqual(facts);
    },
  );

  it("an http: origin is served and names nothing", async () => {
    const port = await listening(createHttpServer((_req, res) => res.end()));
    const witness = new TlsWitness();
    expect(await requestStatus(observed(witness), `http://127.0.0.1:${port}/`)).toBe(200);
    expect(witness.facts()).toEqual({});
  });

  it.each([
    ["the group", ["hybrid-only", "classical-tls13"]],
    ["the version alone", ["classical-tls13", "tls12"]],
  ] as const)("facts() is empty where two connections disagree in %s", async (_in, peers) => {
    const witness = new TlsWitness();
    const connect = observed(witness);
    for (const peer of peers) {
      const { port } = await httpsPeer(peer);
      await requestStatus(connect, `https://127.0.0.1:${port}/`);
    }
    expect(witness.facts()).toEqual({});
  });

  it("the hello of a server that offers TLS 1.1 alone is no refusal through pqRefusalIn", async () => {
    const server = await startServerWithoutTls13("TLSv1.1");
    closers.push(server.close);
    const socket = tlsConnect({ host: "127.0.0.1", port: server.port, ...TRUSTED });
    const [failure] = (await once(socket, "error")) as [Error];

    expect(isPqHandshakeRefusal(failure)).toBe(true);
    expect(pqRefusalIn(failure, { pqKeyExchange: false })).toBe(undefined);
    expect(pqRefusalIn(failure, REQUIRED)?.code).toBe(ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
  });

  it.each([
    ["TLSv1.2", "ECONNRESET"],
    ["TLSv1.1", "ERR_SSL_UNSUPPORTED_PROTOCOL"],
  ] as const)(
    "a server that knows no TLS 1.3 and answers %s keeps its error",
    async (version, code) => {
      const server = await startServerWithoutTls13(version);
      closers.push(server.close);
      const witness = new TlsWitness();
      const { error } = await dial(observed(witness), server.port).answer;
      expect((error as { code?: unknown }).code).toBe(code);
      expect(server.hellos).toBe(1);
      expect(witness.refusal()).toBe(undefined);
    },
  );

  it("a peer's own refusal keeps its error", async () => {
    const port = await tlsPeer({ ecdhCurve: "P-521", minVersion: "TLSv1.3" });
    const witness = new TlsWitness();
    const options = { ...TRUSTED, ecdhCurve: "X25519" };
    const connect = vaultConnector(options, { pqKeyExchange: false, witness });
    const { error } = await dial(connect, port).answer;
    expect((error as { code?: unknown }).code).toBe("ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE");
    expect(witness.refusal()).toBe(undefined);
  });

  it("a full then a resumed TLS 1.2 handshake to one server leaves the facts of the full one, in either order", async () => {
    const port = await tlsPeer({ ecdhCurve: "P-256", maxVersion: "TLSv1.2" });
    const session = await sessionOf(port);
    for (const sessions of [
      [undefined, session],
      [session, undefined],
    ]) {
      const witness = new TlsWitness();
      const reused: boolean[] = [];
      for (const held of sessions) {
        const options = { ...TRUSTED, ...(held ? { session: held } : {}) };
        const connect = vaultConnector(options, { pqKeyExchange: false, witness });
        reused.push((await connected(connect, port)).isSessionReused());
      }
      expect(reused).toEqual(sessions.map((held) => held !== undefined));
      expect(witness.facts()).toEqual({ tls_version: "TLSv1.2", tls_group: "prime256v1" });
    }
  });

  it("a use that saw resumed TLS 1.2 sessions alone names a version and no group", async () => {
    const { port } = await httpsPeer("tls12");
    const session = await sessionOf(port);
    const witness = new TlsWitness();
    const connect = vaultConnector({ ...TRUSTED, session }, { pqKeyExchange: false, witness });
    for (const socket of [await connected(connect, port), await connected(connect, port)]) {
      expect(socket.isSessionReused()).toBe(true);
    }
    expect(witness.facts()).toEqual({ tls_version: "TLSv1.2" });
  });
});

describe.each([
  ["with", true],
  ["without", false],
])("vaultConnector's dials %s the requirement", (_with, pqKeyExchange) => {
  it("answers what undici's own connector returns, the socket of a pending connect", async () => {
    const { port } = await httpsPeer("hybrid-only");
    const { returned, answer } = dial(vaultConnector(TRUSTED, { pqKeyExchange }), port);
    expect(returned).toBeInstanceOf(TLSSocket);
    const { socket } = await answer;
    socket?.destroy();
    expect(socket).toBe(returned);
  });

  it("takes no secureContext, beside which node ignores the pair", async () => {
    const secureContext = createSecureContext({ ca: CERT });
    const refusal = await expectVaultError(
      // @ts-expect-error -- the options' type leaves it out
      () => vaultConnector({ servername: FIXTURE_NAME, secureContext }, { pqKeyExchange }),
      ErrorCode.INVALID_INPUT,
    );
    expect(refusal.message).toBe(
      "A vault connector takes no secureContext, beside which node ignores ca, ecdhCurve and minVersion",
    );
  });

  it("dials the socketPath of its Agent, not the URL's host", async () => {
    const socketPath = freeSocketPath();
    let served = 0;
    const tls = { cert: CERT, key: KEY, ...pqPeerOptions("hybrid-only") };
    const server = createHttpsServer(tls, (_req, res) => {
      served += 1;
      res.end();
    });
    await listening(server, socketPath);
    let dialled = 0;
    const host = createTcpServer((socket) => {
      dialled += 1;
      socket.destroy();
    });
    const port = await listening(host);

    const dispatcher = new Agent({
      connect: vaultConnector(TRUSTED, { pqKeyExchange }),
      socketPath,
    });
    closers.push(() => dispatcher.destroy());
    for (const path of ["/a", "/b"]) {
      const { statusCode, body } = await request(`https://127.0.0.1:${port}${path}`, {
        dispatcher,
      });
      await body.dump();
      expect(statusCode).toBe(200);
    }
    expect({ served, dialled }).toEqual({ served: 2, dialled: 0 });
  });

  it("offers http/1.1 alone where the call asks for it, and h2 beside it otherwise", async () => {
    const offered: string[][] = [];
    const port = await tlsPeer({
      ALPNCallback: ({ protocols }) => {
        offered.push(protocols);
        return "http/1.1";
      },
    });
    const connect = vaultConnector(TRUSTED, { pqKeyExchange });
    for (const extra of [{ allowH2: false }, {}, { allowH2: true }, { allowH2: undefined }]) {
      const { socket } = await dial(connect, port, extra).answer;
      socket?.destroy();
    }
    const both = ["http/1.1", "h2"];
    expect(offered).toEqual([["http/1.1"], both, both, both]);
  });

  it("a WebSocket opens at a server that picks h2 and speaks WebSocket over HTTP/1.1 alone", async () => {
    const picked: unknown[] = [];
    const server = createSecureServer({
      cert: CERT,
      key: KEY,
      allowHTTP1: true,
      ...pqPeerOptions(pqKeyExchange ? "hybrid-only" : "tls12"),
    });
    server.on("secureConnection", (socket: TLSSocket) => picked.push(socket.alpnProtocol));
    server.on("upgrade", (req: { headers: Record<string, string> }, socket: Socket) => {
      const accept = createHash("sha1")
        .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest("base64");
      socket.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
    });
    const port = await listening(server);
    const witness = new TlsWitness();

    const outcome = await through(
      vaultConnector(TRUSTED, { pqKeyExchange, witness }),
      (dispatcher) =>
        new Promise<string>((resolve) => {
          const ws = new WebSocket(`wss://127.0.0.1:${port}/`, { dispatcher });
          ws.addEventListener("open", () => resolve("open"));
          ws.addEventListener("error", () => resolve("error"));
        }),
    );

    expect(outcome).toBe("open");
    expect(picked).toEqual(["h2", "http/1.1"]);
    expect(witness.facts()).toEqual(
      pqKeyExchange
        ? { tls_version: "TLSv1.3", tls_group: "X25519MLKEM768" }
        : { tls_version: "TLSv1.2", tls_group: "X25519" },
    );
  });
});
