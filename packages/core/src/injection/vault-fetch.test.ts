import { readFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createSecureServer } from "node:http2";
import type { Http2ServerRequest, Http2ServerResponse } from "node:http2";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import type { Server } from "node:net";
import { dirname, join } from "node:path";
import { setImmediate } from "node:timers/promises";
import {
  createSecureContext,
  getCACertificates,
  rootCertificates,
  setDefaultCACertificates,
} from "node:tls";
import { fileURLToPath } from "node:url";
import { ErrorCode, VaultError } from "@harpoc/shared";
import {
  expectVaultError,
  listenOnLoopback,
  pqPeerOptions,
  pqPeerRows,
  startLateAlertServer,
  startPqHttpsServer,
  startProxyRecorder,
} from "@harpoc/test-utils";
import type { PqHttpsServer, PqPeer } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import {
  Agent,
  EnvHttpProxyAgent,
  getGlobalDispatcher,
  setGlobalDispatcher,
  FormData as UndiciFormData,
} from "undici";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { NOT_REQUIRED } from "./__fixtures__/key-exchange.js";
import { vaultFetch } from "./vault-fetch.js";

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, createSecureContext: vi.fn(actual.createSecureContext) };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
const pem = (name: string): string => readFileSync(join(CERTS, name), "utf8");
const PAIR = { cert: pem("second-ca-cert.pem"), key: pem("second-ca-key.pem") };
const REQUIRED = { pqKeyExchange: true };

const trusted = getCACertificates("default");
beforeAll(() => setDefaultCACertificates([...trusted, PAIR.cert]));
afterAll(() => setDefaultCACertificates(trusted));

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.mocked(createSecureContext).mockReset();
});

async function listening(server: Server): Promise<number> {
  const { port, close } = await listenOnLoopback(server);
  closers.push(close);
  return port;
}

async function peer(kind: PqPeer): Promise<PqHttpsServer> {
  const server = await startPqHttpsServer(kind, PAIR);
  closers.push(server.close);
  return server;
}

const at = (port: number, scheme = "https"): string => `${scheme}://127.0.0.1:${String(port)}/`;

interface Counted {
  port: number;
  connections: number;
}

async function plainServer(): Promise<Counted> {
  const server = createHttpServer((_req, res) => void res.end("{}"));
  const counted: Counted = { port: 0, connections: 0 };
  server.on("connection", () => (counted.connections += 1));
  counted.port = await listening(server);
  return counted;
}

async function redirecting(to: string): Promise<number> {
  return listening(
    createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }, (_req, res) => {
      res.writeHead(302, { location: to });
      res.end();
    }),
  );
}

interface Arrived {
  protocol: string;
  method: string | undefined;
  type: string | undefined;
  body: Buffer;
}

/** A hybrid peer that speaks one protocol alone, keeps what arrives and answers a body's bytes back. */
async function recording(
  protocol: "HTTP/1.1" | "HTTP/2.0",
): Promise<{ port: number; arrived: Arrived[] }> {
  const arrived: Arrived[] = [];
  const onRequest = (
    req: IncomingMessage | Http2ServerRequest,
    res: ServerResponse | Http2ServerResponse,
  ): void => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const type = req.headers["content-type"];
      arrived.push({ protocol: `HTTP/${req.httpVersion}`, method: req.method, type, body });
      res.setHeader("x-row", String(arrived.length));
      (res as ServerResponse).end(body);
    });
  };
  const options = { ...PAIR, ...pqPeerOptions("hybrid-only") };
  const server =
    protocol === "HTTP/2.0"
      ? createSecureServer(options, onRequest)
      : createHttpsServer(options, onRequest);
  return { port: await listening(server), arrived };
}

const resetInTheHandshake = (): Promise<number> =>
  listening(createTcpServer((socket) => socket.once("data", () => socket.resetAndDestroy())));

/** What undici's `fetch` rejected with, handed on as it threw it: its code is on the `cause`. */
async function failureCause(request: Promise<unknown>): Promise<unknown> {
  let thrown: unknown;
  try {
    await request;
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(TypeError);
  return (thrown as TypeError).cause;
}

const refusedAs = (reason: "context" | "node" | "refused"): string =>
  VaultError.pqKeyExchangeRequired(reason).message;

describe("vaultFetch under pqKeyExchange", () => {
  pqPeerRows({
    start: (kind) => startPqHttpsServer(kind, PAIR),
    use: ({ port }) => vaultFetch(REQUIRED)(at(port)),
    reached: (server) => server.requests,
    agreed: (server) => server.agreed,
    stop: (server) => server.close(),
  });

  it("a plain loopback URL is refused under the requirement and served without", async () => {
    const plain = await plainServer();

    const refusal = await expectVaultError(
      () => vaultFetch(REQUIRED)(at(plain.port, "http")),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expect(refusal.message).toBe(refusedAs("context"));
    expect(plain.connections).toBe(0);

    const answer = await vaultFetch(NOT_REQUIRED)(at(plain.port, "http"));
    expect([answer.status, await answer.text()]).toEqual([200, "{}"]);
    expect(plain.connections).toBe(1);
  });

  it("a Node without the groups is refused when the fetch is made", async () => {
    vi.mocked(createSecureContext).mockImplementationOnce(() => {
      throw Object.assign(new Error("no group"), { code: "ERR_CRYPTO_OPERATION_FAILED" });
    });

    const refusal = await expectVaultError(
      () => vaultFetch(REQUIRED),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(refusedAs("node"));
  });

  it("a request behind a refused one, and one beside it, is told its own outcome and never the refusal", async () => {
    const [classical, hybrid, dead] = [
      await peer("classical-tls13"),
      await peer("hybrid-only"),
      await deadPort(),
    ];
    const request = vaultFetch(REQUIRED);

    await expectVaultError(() => request(at(classical.port)), ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    expect(await failureCause(request(at(dead)))).toMatchObject({ code: "ECONNREFUSED" });
    expect((await request(at(hybrid.port))).status).toBe(200);

    const beside = [classical.port, dead, hybrid.port].map((port) => request(at(port)));
    const settled = await Promise.allSettled(beside);
    expect(settled.map(({ status }) => status)).toEqual(["rejected", "rejected", "fulfilled"]);
    await expectVaultError(() => beside[0] as Promise<unknown>, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
    expect(await failureCause(beside[1] as Promise<unknown>)).toMatchObject({
      code: "ECONNREFUSED",
    });
    expect([classical.agreed, classical.requests]).toEqual([0, 0]);
  });

  it("a reset in the handshake rejects as undici threw it", async () => {
    const port = await resetInTheHandshake();

    const cause = await failureCause(vaultFetch(REQUIRED)(at(port)));

    expect(cause).toMatchObject({ code: "ECONNRESET" });
  });

  it("a certificate no trusted CA signed rejects as undici threw it", async () => {
    const server = await peer("hybrid-only");
    setDefaultCACertificates([...rootCertificates]);
    try {
      const cause = await failureCause(vaultFetch(REQUIRED)(at(server.port)));
      expect(cause).toMatchObject({ code: "DEPTH_ZERO_SELF_SIGNED_CERT" });
      expect(server.requests).toBe(0);
    } finally {
      setDefaultCACertificates([...trusted, PAIR.cert]);
    }
  });

  it("an alert 40 after the agreed handshake rejects as undici threw it", async () => {
    const server = await startLateAlertServer(PAIR);
    closers.push(server.close);

    expect(await failureCause(vaultFetch(REQUIRED)(at(server.port)))).toBe(server.alert);
    expect(server.connections).toBe(1);
  });

  it("a redirect to a plain URL is refused before a dial, and with `redirect: manual` the 3xx is the answer", async () => {
    const plain = await plainServer();
    const port = await redirecting(at(plain.port, "http"));
    const request = vaultFetch(REQUIRED);

    const refusal = await expectVaultError(
      () => request(at(port)),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expect(refusal.message).toBe(refusedAs("context"));

    const answer = await request(at(port), { redirect: "manual" });
    expect([answer.status, answer.headers.get("location")]).toEqual([302, at(plain.port, "http")]);
    expect(plain.connections).toBe(0);
  });

  it("a dispatcher the caller hands in does not take the vault's place", async () => {
    const server = await peer("classical-tls13");
    const own = new Agent();
    closers.push(() => own.destroy());
    const init = { dispatcher: own } as unknown as RequestInit;

    await expectVaultError(
      () => vaultFetch(REQUIRED)(at(server.port), init),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect([server.agreed, server.requests]).toEqual([0, 0]);
  });
});

describe("what vaultFetch sends", () => {
  const TEXT = "pl\u00e4in \u20ac\r\nline";
  const BYTES = Buffer.from(Uint8Array.from({ length: 256 }, (_, index) => index));
  const own = (): ArrayBuffer => new Uint8Array(BYTES).buffer;
  const filled = <F extends { append(name: string, value: string | Blob, file?: string): void }>(
    form: F,
  ): F => {
    form.append("field", TEXT);
    form.append("file", new Blob([BYTES]), "row.bin");
    return form;
  };

  it.each(["HTTP/1.1", "HTTP/2.0"] as const)(
    "over %s a HEAD and a POST with a body arrive as sent under the requirement, their answers read",
    async (protocol) => {
      const { port, arrived } = await recording(protocol);
      const request = vaultFetch(REQUIRED);
      const headers = { "content-type": "application/jose+json" };

      const head = await request(at(port), { method: "HEAD" });
      expect([head.status, head.headers.get("x-row"), await head.text()]).toEqual([200, "1", ""]);
      const post = await request(at(port), { method: "POST", headers, body: TEXT });
      expect([post.status, post.headers.get("x-row"), await post.text()]).toEqual([200, "2", TEXT]);

      expect(arrived).toEqual([
        { protocol, method: "HEAD", type: undefined, body: Buffer.alloc(0) },
        { protocol, method: "POST", type: headers["content-type"], body: Buffer.from(TEXT) },
      ]);
    },
  );

  it("each body the fetch standard knows arrives byte for byte, a FormData being undici's", async () => {
    const { port, arrived } = await recording("HTTP/1.1");
    const request = vaultFetch(NOT_REQUIRED);
    const wide = new Uint8Array(300);
    wide.set(BYTES, 20);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(BYTES.subarray(0, 100)));
        controller.enqueue(new Uint8Array(BYTES.subarray(100)));
        controller.close();
      },
    });
    const bodies: [string, unknown, Buffer][] = [
      ["a text", TEXT, Buffer.from(TEXT)],
      [
        "a URLSearchParams",
        new URLSearchParams({ a: "1 \u00e4", b: "&" }),
        Buffer.from("a=1+%C3%A4&b=%26"),
      ],
      ["an ArrayBuffer", own(), BYTES],
      ["a view", wide.subarray(20, 276), BYTES],
      ["a DataView", new DataView(wide.buffer, 20, 256), BYTES],
      ["a Blob", new Blob([BYTES]), BYTES],
      ["a ReadableStream", stream, BYTES],
    ];

    for (const [, body] of bodies) {
      const init = { method: "POST", body, duplex: "half" } as RequestInit;
      await (await request(at(port), init)).arrayBuffer();
    }
    const form = { method: "POST", body: filled(new UndiciFormData()) } as unknown as RequestInit;
    await (await request(at(port), form)).arrayBuffer();

    const sentForm = arrived.pop() as Arrived;
    expect(
      arrived.map(({ body }, index) => [
        bodies[index]?.[0],
        body.equals(bodies[index]?.[2] as Buffer),
      ]),
    ).toEqual(bodies.map(([kind]) => [kind, true]));
    const read = await new Response(new Uint8Array(sentForm.body), {
      headers: { "content-type": sentForm.type as string },
    }).formData();
    expect(read.get("field")).toBe(TEXT);
    expect(Buffer.from(await (read.get("file") as File).arrayBuffer()).equals(BYTES)).toBe(true);
  });

  it.each([
    ["a FormData of node's own", () => filled(new FormData())],
    ["a SharedArrayBuffer", () => new SharedArrayBuffer(4)],
    ["a view of a SharedArrayBuffer", () => new Uint8Array(new SharedArrayBuffer(4))],
    ["an iterable of byte arrays", () => [new Uint8Array(4)]],
    ["a plain object", () => ({ a: 1 })],
    ["an object whose async iterator is undefined", () => ({ [Symbol.asyncIterator]: undefined })],
    ["a Proxy around a FormData of undici's", () => new Proxy(filled(new UndiciFormData()), {})],
    ["a function", () => () => TEXT],
    ["a class", () => Agent],
    ["a number", () => 5],
  ])("%s as the body is refused before a dial, not sent as its text", async (_what, body) => {
    const plain = await plainServer();
    const init = { method: "POST", body: body() } as unknown as RequestInit;

    const refusal = await expectVaultError(
      () => vaultFetch(NOT_REQUIRED)(at(plain.port, "http"), init),
      ErrorCode.INVALID_INPUT,
    );

    expect(refusal.message).toBe(
      "vaultFetch cannot send this body: it takes a text, an ArrayBuffer or a view of one, a URLSearchParams, a Blob, a stream or a FormData of undici's",
    );
    expect(plain.connections).toBe(0);
  });

  it("a body is read once: what was judged is what arrives, whatever a second read would answer", async () => {
    const { port, arrived } = await recording("HTTP/1.1");
    const answering = (...answers: unknown[]): RequestInit =>
      ({
        method: "POST",
        get body() {
          return answers.shift();
        },
      }) as unknown as RequestInit;

    await (await vaultFetch(NOT_REQUIRED)(at(port), answering(TEXT))).text();
    await (
      await vaultFetch(NOT_REQUIRED)(at(port), answering(TEXT, filled(new FormData())))
    ).text();

    expect(arrived.map(({ body }) => body.toString())).toEqual([TEXT, TEXT]);
  });

  it.each([5, "POST", true])(
    "an init that is no object is refused before a dial: %s",
    async (init) => {
      const plain = await plainServer();

      const refusal = await expectVaultError(
        () => vaultFetch(NOT_REQUIRED)(at(plain.port, "http"), init as unknown as RequestInit),
        ErrorCode.INVALID_INPUT,
      );

      expect(refusal.message).toBe("vaultFetch takes a request's options as an object");
      expect(plain.connections).toBe(0);
    },
  );

  it("a Request of node's own is refused before a dial where a URL is asked for", async () => {
    const plain = await plainServer();

    const refusal = await expectVaultError(
      () => vaultFetch(NOT_REQUIRED)(new Request(at(plain.port, "http"))),
      ErrorCode.INVALID_INPUT,
    );

    expect(refusal.message).toBe("vaultFetch takes a URL, not a Request of node's own");
    expect(plain.connections).toBe(0);
  });

  it("the members an init inherits are sent too, as those of a Request handed as one", async () => {
    const { port, arrived } = await recording("HTTP/1.1");
    const member = { method: "POST", headers: { "content-type": "application/x-row" }, body: TEXT };

    for (const init of [Object.create(member) as RequestInit, new Request(at(port), member)]) {
      await (await vaultFetch(NOT_REQUIRED)(at(port), init)).text();
    }

    const sent = {
      protocol: "HTTP/1.1",
      method: "POST",
      type: "application/x-row",
      body: Buffer.from(TEXT),
    };
    expect(arrived).toEqual([sent, sent]);
  });
});

describe("vaultFetch, with the requirement or without it", () => {
  it("by its type a fetch is not made without the requirement's member, nor without the options", () => {
    const refusedByType = [
      // @ts-expect-error the member is required
      () => vaultFetch({}),
      // @ts-expect-error the argument is required
      () => vaultFetch(),
    ];
    expect(refusedByType).toHaveLength(2);
  });

  it.each([
    ["pqKeyExchange: false, a server of TLS 1.2", NOT_REQUIRED, "tls12"],
    ["pqKeyExchange: false", NOT_REQUIRED, "classical-tls13"],
    ["pqKeyExchange: true", REQUIRED, "hybrid-only"],
  ] as const)(
    "%s: dials the server itself past the proxy that undici's global dispatcher takes",
    async (_what, options, kind) => {
      const server = await peer(kind);
      const recorder = await startProxyRecorder();
      closers.push(recorder.close);
      const before = getGlobalDispatcher();
      const proxying = new EnvHttpProxyAgent({
        httpProxy: recorder.url,
        httpsProxy: recorder.url,
        noProxy: "",
      });
      closers.push(() => proxying.destroy());
      setGlobalDispatcher(proxying);
      try {
        const outcome = await vaultFetch(options)(at(server.port)).then(
          ({ status }) => status,
          () => "failed",
        );
        expect({ proxy: recorder.seen, outcome, requests: server.requests }).toEqual({
          proxy: [],
          outcome: 200,
          requests: 1,
        });
      } finally {
        setGlobalDispatcher(before);
      }
    },
  );

  it("the requests of one fetch share a connection, those of another make their own", async () => {
    const server = await peer("hybrid-only");
    const [first, second] = [vaultFetch(NOT_REQUIRED), vaultFetch(NOT_REQUIRED)];

    for (const request of [first, first, second]) {
      await (await request(at(server.port))).text();
      // undici takes the connection back a turn behind the body's end.
      await setImmediate();
    }

    expect([server.requests, server.agreed]).toEqual([3, 2]);
  });
});
