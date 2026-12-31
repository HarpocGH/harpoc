import { createServer } from "node:http";
import type { IncomingHttpHeaders, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { MAX_HTTP_RESPONSE_BYTES, readBodyCapped } from "@harpoc/shared";
import type { CappedBodyRead } from "@harpoc/shared";
import { allZero } from "@harpoc/test-utils";
import { Agent, EnvHttpProxyAgent, getGlobalDispatcher, setGlobalDispatcher } from "undici";
import type { MockInstance } from "vitest";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { withProcessEnv } from "./__fixtures__/git-suite.js";
import { NOT_REQUIRED } from "./__fixtures__/key-exchange.js";
import { answerObject, answerSeconds, pinnedPost } from "./pinned-post.js";
import type { ValidatedUrl } from "../index.js";

vi.mock("@harpoc/shared", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/shared")>();
  return { ...actual, readBodyCapped: vi.fn(actual.readBodyCapped) };
});

interface SeenRequest {
  method: string | undefined;
  url: string | undefined;
  headers: IncomingHttpHeaders;
  body: string;
}

const DEADLINE_MS = 10_000;
const SILENT_DEADLINE_MS = 500;
const OBJECT_TEXT = '{"token_type":"bearer","expires_in":3600}';
const SPACED_TEXT = ` \r\n\t${OBJECT_TEXT}\n `;
const BYTE_ORDER_MARK = Buffer.from([0xef, 0xbb, 0xbf]);
const FORM = {
  headers: {
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
    "X-Pinned-Probe": "as handed",
  },
  body: "grant_type=client_credentials&scope=read%20write",
};

const seen: SeenRequest[] = [];
let server: Server;
let port: number;
let refusedPort: number;

function answer(path: string, res: ServerResponse): void {
  switch (path) {
    case "/redirect":
      res.writeHead(302, { location: "/followed" });
      res.write("a body that never ends");
      return;
    case "/bom":
      res.end(Buffer.concat([BYTE_ORDER_MARK, Buffer.from(OBJECT_TEXT)]));
      return;
    case "/spaced":
      res.end(SPACED_TEXT);
      return;
    case "/empty":
      res.end();
      return;
    case "/at-cap":
      res.end(Buffer.alloc(MAX_HTTP_RESPONSE_BYTES, 0x61));
      return;
    case "/over-cap":
      res.end(Buffer.alloc(MAX_HTTP_RESPONSE_BYTES + 1, 0x61));
      return;
    case "/cut":
      res.writeHead(200, { "content-length": "64" });
      res.write("cut short", () => res.socket?.destroy());
      return;
    case "/silent":
      return;
    case "/stall":
      res.writeHead(200);
      res.write("a body that never ends");
      return;
    default:
      res.end(OBJECT_TEXT);
  }
}

function pinnedTo(hostname: string): ValidatedUrl {
  return { url: new URL(`http://${hostname}:${port}/`), resolvedAddresses: ["127.0.0.1"] };
}

function loopbackLiteral(path: string, onPort = port): ValidatedUrl {
  return { url: new URL(`http://127.0.0.1:${onPort}${path}`) };
}

beforeAll(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      seen.push({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
      answer(req.url ?? "/", res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;

  const closed = createServer();
  await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
  refusedPort = (closed.address() as AddressInfo).port;
  await new Promise<void>((resolve, reject) =>
    closed.close((err) => (err ? reject(err) : resolve())),
  );
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) =>
    server.close((err) => (err ? reject(err) : resolve())),
  );
});

beforeEach(() => {
  seen.length = 0;
});

describe("pinnedPost: the pin", () => {
  it("a name that resolves nowhere reaches the server at its pinned address: POST, the headers and the body as handed, the Host header kept", async () => {
    const answered = await pinnedPost(
      pinnedTo("token.pinned.test"),
      FORM,
      DEADLINE_MS,
      NOT_REQUIRED,
    );

    expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      method: "POST",
      url: "/",
      body: FORM.body,
      headers: {
        host: `token.pinned.test:${port}`,
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
        "x-pinned-probe": "as handed",
      },
    });
  });

  it("an endpoint spelled in upper case with a trailing dot reaches its pinned address", async () => {
    const validated: ValidatedUrl = {
      url: new URL(`http://TOKEN.Pinned.Test.:${port}/`),
      resolvedAddresses: ["127.0.0.1"],
    };

    const answered = await pinnedPost(validated, FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
    expect(seen.map((request) => request.headers.host)).toEqual([`token.pinned.test.:${port}`]);
  });

  it("a loopback literal without addresses reaches the server", async () => {
    const answered = await pinnedPost(loopbackLiteral("/"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
    expect(seen.map((request) => request.headers.host)).toEqual([`127.0.0.1:${port}`]);
  });

  it("an empty address list for a name is a failed lookup: it rejects, its cause ENOTFOUND, and nothing reaches the server", async () => {
    let thrown: unknown;
    try {
      await pinnedPost(
        { url: new URL(`http://localhost:${port}/`), resolvedAddresses: [] },
        FORM,
        DEADLINE_MS,
        NOT_REQUIRED,
      );
    } catch (err) {
      thrown = err;
    }

    expect((thrown as { cause?: { code?: unknown } } | undefined)?.cause?.code).toBe("ENOTFOUND");
    expect(seen).toEqual([]);
  });

  it("the request's user-agent is undici's own: undici", async () => {
    await pinnedPost(loopbackLiteral("/"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(seen[0]?.headers["user-agent"]).toBe("undici");
  });

  it("an environment proxy is not taken: HTTP_PROXY and HTTPS_PROXY set and an EnvHttpProxyAgent as undici's global dispatcher, the request reaches its pinned address and the proxy sees nothing", async () => {
    const proxied: (string | undefined)[] = [];
    const proxy = createServer((req, res) => {
      proxied.push(req.url);
      res.writeHead(502);
      res.end();
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    try {
      const proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
      const answered = await withProcessEnv(
        {
          HTTP_PROXY: proxyUrl,
          http_proxy: proxyUrl,
          HTTPS_PROXY: proxyUrl,
          https_proxy: proxyUrl,
          NO_PROXY: "",
          no_proxy: "",
        },
        async () => {
          const previous = getGlobalDispatcher();
          const envAgent = new EnvHttpProxyAgent();
          setGlobalDispatcher(envAgent);
          try {
            return await pinnedPost(pinnedTo("token.pinned.test"), FORM, DEADLINE_MS, NOT_REQUIRED);
          } finally {
            setGlobalDispatcher(previous);
            await envAgent.close();
          }
        },
      );

      expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
      expect(seen.map((request) => request.headers.host)).toEqual([`token.pinned.test:${port}`]);
      expect(proxied).toEqual([]);
    } finally {
      proxy.closeAllConnections();
      await new Promise<void>((resolve, reject) =>
        proxy.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });
});

describe("pinnedPost: the answer", () => {
  it("a 302 whose body never ends answers its status without a text, well inside the deadline, and is not followed", async () => {
    const started = performance.now();
    const answered = await pinnedPost(
      loopbackLiteral("/redirect"),
      FORM,
      DEADLINE_MS,
      NOT_REQUIRED,
    );
    const elapsed = performance.now() - started;

    expect(answered).toStrictEqual({ status: 302, text: undefined });
    expect(elapsed).toBeLessThan(2_000);
    expect(seen.map((request) => request.url)).toEqual(["/redirect"]);
  });

  it("a 200 answers its text", async () => {
    const answered = await pinnedPost(loopbackLiteral("/"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
  });

  it.each([
    { path: "/", length: Buffer.byteLength(OBJECT_TEXT) },
    { path: "/bom", length: BYTE_ORDER_MARK.length + Buffer.byteLength(OBJECT_TEXT) },
  ])(
    "the answer's assembled bytes at $path are zero once its text is decoded",
    async ({ path, length }) => {
      vi.mocked(readBodyCapped).mockClear();

      const answered = await pinnedPost(loopbackLiteral(path), FORM, DEADLINE_MS, NOT_REQUIRED);

      expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
      const reads = vi.mocked(readBodyCapped).mock.results;
      expect(reads).toHaveLength(1);
      const read = (await reads[0]?.value) as CappedBodyRead;
      expect(read.ok).toBe(true);
      const bytes = (read as { bytes: Uint8Array }).bytes;
      expect(bytes.length).toBe(length);
      expect(allZero(bytes)).toBe(true);
    },
  );

  it("the answer's body is read under zeroChunks, so each chunk undici handed is zeroed once copied", async () => {
    vi.mocked(readBodyCapped).mockClear();

    const answered = await pinnedPost(loopbackLiteral("/"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
    expect(vi.mocked(readBodyCapped).mock.calls.map((args) => args[2])).toEqual([
      { zeroChunks: true },
    ]);
  });

  it("a body that begins with a byte order mark answers the text without it, which answerObject reads as the object", async () => {
    const answered = await pinnedPost(loopbackLiteral("/bom"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: OBJECT_TEXT });
    expect(answerObject(answered.text)).toStrictEqual({ token_type: "bearer", expires_in: 3600 });
  });

  it("a body with white space around the object answers it as sent, which answerObject reads as the object", async () => {
    const answered = await pinnedPost(loopbackLiteral("/spaced"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: SPACED_TEXT });
    expect(answerObject(answered.text)).toStrictEqual({ token_type: "bearer", expires_in: 3600 });
  });

  it("an empty body answers an empty text, which answerObject reads as no object", async () => {
    const answered = await pinnedPost(loopbackLiteral("/empty"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: "" });
    expect(answerObject(answered.text)).toBeUndefined();
  });

  it("a body of MAX_HTTP_RESPONSE_BYTES answers its text", async () => {
    const answered = await pinnedPost(loopbackLiteral("/at-cap"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered.status).toBe(200);
    expect(answered.text?.length).toBe(MAX_HTTP_RESPONSE_BYTES);
  });

  it("a body one byte over MAX_HTTP_RESPONSE_BYTES answers no text, the status kept", async () => {
    const answered = await pinnedPost(
      loopbackLiteral("/over-cap"),
      FORM,
      DEADLINE_MS,
      NOT_REQUIRED,
    );

    expect(answered.status).toBe(200);
    expect("text" in answered).toBe(true);
    expect(answered.text?.length).toBeUndefined();
  });

  it("a socket closed inside the body answers no text, the status kept", async () => {
    const answered = await pinnedPost(loopbackLiteral("/cut"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered).toStrictEqual({ status: 200, text: undefined });
  });

  it("a 200 whose body stalls answers no text at timeoutMs, the status kept", async () => {
    const started = performance.now();
    const answered = await pinnedPost(
      loopbackLiteral("/stall"),
      FORM,
      SILENT_DEADLINE_MS,
      NOT_REQUIRED,
    );
    const elapsed = performance.now() - started;

    expect(answered).toStrictEqual({ status: 200, text: undefined });
    expect(elapsed).toBeGreaterThanOrEqual(SILENT_DEADLINE_MS - 50);
    expect(elapsed).toBeLessThan(2_000);
  }, 5_000);
});

describe("pinnedPost: the failures", () => {
  it("a refused port rejects with the failure whose cause names ECONNREFUSED", async () => {
    let thrown: unknown;
    try {
      await pinnedPost(loopbackLiteral("/", refusedPort), FORM, DEADLINE_MS, NOT_REQUIRED);
    } catch (err) {
      thrown = err;
    }

    expect((thrown as { cause?: { code?: unknown } } | undefined)?.cause?.code).toBe(
      "ECONNREFUSED",
    );
  });

  it("a server that never answers rejects at timeoutMs with a failure named TimeoutError", async () => {
    let thrown: unknown;
    const started = performance.now();
    try {
      await pinnedPost(loopbackLiteral("/silent"), FORM, SILENT_DEADLINE_MS, NOT_REQUIRED);
    } catch (err) {
      thrown = err;
    }
    const elapsed = performance.now() - started;

    expect((thrown as { name?: unknown } | undefined)?.name).toBe("TimeoutError");
    expect(elapsed).toBeGreaterThanOrEqual(SILENT_DEADLINE_MS - 50);
    expect(elapsed).toBeLessThan(2_000);
    expect(seen.map((request) => request.url)).toEqual(["/silent"]);
  }, 5_000);
});

describe("pinnedPost: the dispatcher", () => {
  let destroySpy: MockInstance;

  beforeAll(() => {
    destroySpy = vi.spyOn(Agent.prototype, "destroy");
  });

  afterAll(() => {
    destroySpy.mockRestore();
  });

  beforeEach(() => {
    destroySpy.mockClear();
  });

  function expectOneDestroyedAgent(): void {
    const receivers = [...new Set(destroySpy.mock.contexts)];
    expect(receivers).toHaveLength(1);
    expect(receivers[0]).toBeInstanceOf(Agent);
    expect((receivers[0] as Agent).destroyed).toBe(true);
  }

  it("is destroyed after a success", async () => {
    const answered = await pinnedPost(loopbackLiteral("/"), FORM, DEADLINE_MS, NOT_REQUIRED);

    expect(answered.status).toBe(200);
    expectOneDestroyedAgent();
  });

  it("is destroyed after a 302", async () => {
    const answered = await pinnedPost(
      loopbackLiteral("/redirect"),
      FORM,
      DEADLINE_MS,
      NOT_REQUIRED,
    );

    expect(answered.status).toBe(302);
    expectOneDestroyedAgent();
  });

  it("is destroyed after a rejection", async () => {
    let thrown: unknown;
    try {
      await pinnedPost(loopbackLiteral("/", refusedPort), FORM, DEADLINE_MS, NOT_REQUIRED);
    } catch (err) {
      thrown = err;
    }

    expect(thrown).toBeDefined();
    expectOneDestroyedAgent();
  });
});

describe("answerObject", () => {
  it.each([
    ["undefined", undefined],
    ['""', ""],
    ['"x"', "x"],
    ['"null"', "null"],
    ['"[]"', "[]"],
    ['"7"', "7"],
    ['"true"', "true"],
    [`'"s"'`, '"s"'],
  ])("reads %s as no object", (_label, text) => {
    expect(answerObject(text)).toBeUndefined();
  });

  it.each([
    ['"{}"', "{}", {}],
    [`'{"a":1}'`, '{"a":1}', { a: 1 }],
  ])("reads %s as its object", (_label, text, object) => {
    expect(answerObject(text)).toStrictEqual(object);
  });
});

describe("answerSeconds", () => {
  it.each([
    [3600, 3600],
    [3600.5, 3600],
    [3599.9999, 3599],
    [1, 1],
    [1.9, 1],
    [2147483647, 2147483647],
    [2147483647.5, 2147483647],
    ["3600", 3600],
    ["0003600", 3600],
    ["1", 1],
    ["2147483647", 2147483647],
  ])("%o reads %o", (input, answer) => {
    expect(answerSeconds(input)).toBe(answer);
  });

  it.each([
    [0],
    [0.9],
    [-1],
    [-0],
    [Number.NaN],
    [JSON.parse("1e400") as unknown],
    [-Infinity],
    [2147483648],
    [1e300],
    ["0"],
    ["2147483648"],
    ["12345678901"],
    ["00000000001"],
    [" 60"],
    ["60 "],
    ["1e3"],
    ["0x10"],
    ["3600.5"],
    ["-1"],
    [""],
    [true],
    [null],
    [undefined],
    [{}],
    [[]],
    [[5]],
  ])("%o reads as none", (input) => {
    expect(answerSeconds(input)).toBeUndefined();
  });
});
