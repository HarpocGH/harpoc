import { beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, echoField, recordOf } from "@harpoc/shared";

const lookupMock = vi.hoisted(() => vi.fn());

vi.mock("node:dns", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:dns")>();
  return { ...actual, promises: { ...actual.promises, lookup: lookupMock }, lookup: vi.fn() };
});

import { loopbackBindAddress, validateHostPort, validateUrl } from "./url-validator.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";

const NODE_TEXT = "node-own-text-5b1d";
const MARKER = "zq-foreign-text-marker";
const PRIVATE_ANSWER = "10.20.30.40";
const REBIND_URL = "https://rebind.example.com/";
const REBIND_HOST = "db.example.test";

/** A resolver that answers `addresses` in the shape each validator asks for: a list under `all`, else the first. */
function answering(...addresses: string[]): void {
  const entries = addresses.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  lookupMock.mockImplementation(async (_host: string, options?: { all?: boolean }) =>
    options?.all === true ? entries : entries[0],
  );
}

function resolverFailures(host: string): [string, unknown, string][] {
  return [
    [
      "an Error with a code",
      Object.assign(new Error(`getaddrinfo ENOTFOUND ${host} ${NODE_TEXT}`), { code: "ENOTFOUND" }),
      "ENOTFOUND",
    ],
    [
      "an Error without a code",
      new Error(`getaddrinfo EAI_AGAIN ${host} ${NODE_TEXT}`),
      "unknown error",
    ],
    ["a thrown string", `getaddrinfo ${host} ${NODE_TEXT}`, "unknown error"],
  ];
}

// The pre-flight A/AAAA resolution branch of validateUrl — reached only for
// public hostnames, so node:dns is mocked (test-env convention: no real DNS).
describe("validateUrl DNS resolution", () => {
  beforeEach(() => {
    lookupMock.mockReset();
  });

  it("resolves all addresses and returns them in order for pinning", async () => {
    lookupMock.mockResolvedValue([
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:21f:cb07:6820:80da:af6b:8b2c", family: 6 },
    ]);

    const result = await validateUrl("https://multi.example.com/api");

    expect(lookupMock).toHaveBeenCalledWith("multi.example.com", { all: true });
    expect(result.resolvedAddresses).toEqual([
      "93.184.216.34",
      "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
    ]);
  });

  it("blocks the request when any resolved address is private (multi-A rebinding)", async () => {
    lookupMock.mockResolvedValue([
      { address: "93.184.216.34", family: 4 },
      { address: "10.0.0.5", family: 4 },
    ]);

    await expect(validateUrl("https://rebind.example.com/")).rejects.toMatchObject({
      code: ErrorCode.SSRF_BLOCKED,
    });
  });

  it("blocks the request when the hostname resolves to loopback", async () => {
    lookupMock.mockResolvedValue([{ address: "127.0.0.1", family: 4 }]);

    await expect(validateUrl("https://rebind.example.com/")).rejects.toMatchObject({
      code: ErrorCode.SSRF_BLOCKED,
    });
  });

  it("fails with DNS_RESOLUTION_FAILED when the lookup returns no addresses", async () => {
    lookupMock.mockResolvedValue([]);

    await expect(validateUrl("https://empty.example.com/")).rejects.toMatchObject({
      code: ErrorCode.DNS_RESOLUTION_FAILED,
    });
  });

  it("fails with DNS_RESOLUTION_FAILED when the resolver errors", async () => {
    lookupMock.mockRejectedValue(new Error("getaddrinfo ENOTFOUND"));

    await expect(validateUrl("https://missing.example.com/")).rejects.toMatchObject({
      code: ErrorCode.DNS_RESOLUTION_FAILED,
    });
  });

  it.each(resolverFailures("missing.example.com"))(
    "the resolver's failure names its errno code, never its text: %s",
    async (_case, failure, named) => {
      lookupMock.mockRejectedValue(failure);

      const err = await expectVaultError(
        () => validateUrl("https://missing.example.com/"),
        ErrorCode.DNS_RESOLUTION_FAILED,
      );
      expectAbsent(err.message, NODE_TEXT);
      expect(err.message).toBe(`DNS resolution failed for missing.example.com: ${named}`);
    },
  );

  it("resolves the hostname the parser takes from https:///path and fails on one code", async () => {
    lookupMock.mockRejectedValue(new Error("getaddrinfo ENOTFOUND path"));

    await expectVaultError(() => validateUrl("https:///path"), ErrorCode.DNS_RESOLUTION_FAILED);
    expect(lookupMock).toHaveBeenCalledExactlyOnceWith("path", { all: true });
  });
});

describe("validateHostPort DNS resolution", () => {
  beforeEach(() => {
    lookupMock.mockReset();
  });

  it("refuses a hostname that resolves to a private address", async () => {
    lookupMock.mockResolvedValue({ address: "10.0.0.1", family: 4 });

    await expectVaultError(() => validateHostPort("db.example.test", 5432), ErrorCode.SSRF_BLOCKED);
    expect(lookupMock).toHaveBeenCalledExactlyOnceWith("db.example.test");
  });

  it("fails with DNS_RESOLUTION_FAILED when the resolver errors", async () => {
    lookupMock.mockRejectedValue(new Error("getaddrinfo ENOTFOUND db.example.test"));

    await expectVaultError(
      () => validateHostPort("db.example.test", 5432),
      ErrorCode.DNS_RESOLUTION_FAILED,
    );
    expect(lookupMock).toHaveBeenCalledExactlyOnceWith("db.example.test");
  });

  it.each(resolverFailures("db.example.test"))(
    "the resolver's failure names its errno code, never its text: %s",
    async (_case, failure, named) => {
      lookupMock.mockRejectedValue(failure);

      const err = await expectVaultError(
        () => validateHostPort("db.example.test", 5432),
        ErrorCode.DNS_RESOLUTION_FAILED,
      );
      expectAbsent(err.message, NODE_TEXT);
      expect(err.message).toBe(`DNS resolution failed for db.example.test: ${named}`);
    },
  );

  it.each([
    ["bücher.example", 5432],
    ["\u212Aexample.com", 993],
  ])("refuses the non-ASCII host %j as ill-formed before the lookup", async (host, port) => {
    lookupMock.mockResolvedValue({ address: "93.184.216.34", family: 4 });

    const err = await expectVaultError(() => validateHostPort(host, port), ErrorCode.SSRF_BLOCKED);
    expect(err.message).toBe(`SSRF blocked: ${JSON.stringify(host)} is not a well-formed host`);
    expect(lookupMock).toHaveBeenCalledTimes(0);
  });

  it("returns the resolved public address for pinning and the hostname unchanged", async () => {
    lookupMock.mockResolvedValue({ address: "93.184.216.34", family: 4 });

    const result = await validateHostPort("db.example.test", 5432);

    expect(lookupMock).toHaveBeenCalledExactlyOnceWith("db.example.test");
    expect(result).toEqual({
      host: "db.example.test",
      port: 5432,
      resolvedAddress: "93.184.216.34",
    });
  });
});

describe("a refusal without a subject is built from strings, as the egress proxy, a redirect hop and oauth-proxy's flows get it", () => {
  beforeEach(() => {
    lookupMock.mockReset();
  });

  it.each<[string, () => Promise<unknown>, ErrorCode]>([
    [
      "validateUrl, a lookup that answers no address",
      () => {
        lookupMock.mockResolvedValue([]);
        return validateUrl("https://empty.example.com/");
      },
      ErrorCode.DNS_RESOLUTION_FAILED,
    ],
    [
      "validateUrl, a private answer",
      () => {
        lookupMock.mockResolvedValue([{ address: "10.0.0.5", family: 4 }]);
        return validateUrl("https://rebind.example.com/");
      },
      ErrorCode.SSRF_BLOCKED,
    ],
    [
      "validateUrl, a failed lookup",
      () => {
        lookupMock.mockRejectedValue(
          Object.assign(new Error("getaddrinfo"), { code: "ENOTFOUND" }),
        );
        return validateUrl("https://missing.example.com/");
      },
      ErrorCode.DNS_RESOLUTION_FAILED,
    ],
    [
      "validateHostPort, a private answer",
      () => {
        lookupMock.mockResolvedValue({ address: "10.0.0.5", family: 4 });
        return validateHostPort("db.example.test", 5432);
      },
      ErrorCode.SSRF_BLOCKED,
    ],
    [
      "validateHostPort, a failed lookup",
      () => {
        lookupMock.mockRejectedValue(
          Object.assign(new Error("getaddrinfo"), { code: "ENOTFOUND" }),
        );
        return validateHostPort("db.example.test", 5432);
      },
      ErrorCode.DNS_RESOLUTION_FAILED,
    ],
  ])("%s: no record", async (_case, call, code) => {
    const err = await expectVaultError(call, code);

    expect(recordOf(err)).toBeUndefined();
  });

  it.each<[string, () => Promise<unknown>, string]>([
    ["validateUrl", () => validateUrl("https://missing.example.com/"), "missing.example.com"],
    ["validateHostPort", () => validateHostPort("db.example.test", 5432), "db.example.test"],
  ])(
    "%s: a failed lookup whose code is no errno name reads unknown error",
    async (_case, call, host) => {
      lookupMock.mockRejectedValue(Object.assign(new Error("getaddrinfo"), { code: MARKER }));

      const err = await expectVaultError(call, ErrorCode.DNS_RESOLUTION_FAILED);

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(`DNS resolution failed for ${host}: unknown error`);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("a name the lookup answers with a private address is refused naming no address, with a subject and without", () => {
  beforeEach(() => {
    lookupMock.mockReset();
    answering(PRIVATE_ANSWER);
  });

  it.each<[string, () => Promise<unknown>, string]>([
    [
      "validateUrl without a subject",
      () => validateUrl(REBIND_URL),
      "SSRF blocked: rebind.example.com resolves to a private/internal IP address",
    ],
    [
      "validateUrl with a subject",
      () => validateUrl(REBIND_URL, undefined, { parts: echoField({ url: REBIND_URL }, "url") }),
      `SSRF blocked: ${REBIND_URL} resolves to a private/internal IP address`,
    ],
    [
      "validateUrl with a subject that still carries the deprecated values",
      () =>
        validateUrl(REBIND_URL, undefined, {
          parts: echoField({ url: REBIND_URL }, "url"),
          values: [PRIVATE_ANSWER],
        }),
      `SSRF blocked: ${REBIND_URL} resolves to a private/internal IP address`,
    ],
    [
      "validateHostPort without a subject",
      () => validateHostPort(REBIND_HOST, 5432),
      `SSRF blocked: ${REBIND_HOST} resolves to a private/internal IP address`,
    ],
    [
      "validateHostPort with a subject",
      () =>
        validateHostPort(REBIND_HOST, 5432, { parts: echoField({ host: REBIND_HOST }, "host") }),
      `SSRF blocked: ${REBIND_HOST} resolves to a private/internal IP address`,
    ],
    [
      "validateHostPort with a subject that still carries the deprecated values",
      () =>
        validateHostPort(REBIND_HOST, 5432, {
          parts: echoField({ host: REBIND_HOST }, "host"),
          values: [PRIVATE_ANSWER],
        }),
      `SSRF blocked: ${REBIND_HOST} resolves to a private/internal IP address`,
    ],
  ])(
    "%s: SSRF_BLOCKED in a private literal's words, the answer named nowhere",
    async (_case, call, text) => {
      const err = await expectVaultError(call, ErrorCode.SSRF_BLOCKED);

      expectAbsent(err.message, PRIVATE_ANSWER);
      expect(err.message).toBe(text);
      expect(lookupMock).toHaveBeenCalledTimes(1);
    },
  );
});

const LOOPBACK_PAIR = ["::1", "127.0.0.1"];
const OFF_LOOPBACK = "203.0.113.7";
const LOCALHOST_URL = "http://localhost:8080/v1";
const NOT_LOOPBACK = "resolves to an address that is not loopback";

const ANSWERS_OFF_LOOPBACK: [string, string[]][] = [
  ["an address off loopback alone", [OFF_LOOPBACK]],
  ["one beside a loopback answer, after it", ["127.0.0.1", OFF_LOOPBACK]],
  ["one beside a loopback answer, before it", [OFF_LOOPBACK, "127.0.0.1"]],
  ["the unspecified address", ["0.0.0.0"]],
  ["a private address beside ::1", ["::1", "10.0.0.1"]],
];

describe("the name localhost is looked up once and approved only where every answer is loopback", () => {
  beforeEach(() => {
    lookupMock.mockReset();
  });

  it.each([
    [LOCALHOST_URL, LOOPBACK_PAIR],
    ["http://LOCALHOST:8080/v1", LOOPBACK_PAIR],
    ["https://localhost/v1", LOOPBACK_PAIR],
    [LOCALHOST_URL, ["127.0.0.1", "::1"]],
    [LOCALHOST_URL, ["127.0.0.1"]],
    [LOCALHOST_URL, ["::1"]],
    [LOCALHOST_URL, ["127.0.0.2", "::ffff:127.0.0.1"]],
  ])(
    "validateUrl(%j) answered %j: every answer returned for the pin, in the system's order, from one lookup with all",
    async (url, answers) => {
      answering(...answers);

      const result = await validateUrl(url);

      expect(lookupMock).toHaveBeenCalledExactlyOnceWith("localhost", { all: true });
      expect(result.resolvedAddresses).toEqual(answers);
    },
  );

  it.each([
    ["localhost", LOOPBACK_PAIR],
    ["LOCALHOST", LOOPBACK_PAIR],
    ["localhost", ["127.0.0.1"]],
    ["localhost", ["::1"]],
  ])(
    "validateHostPort(%j) answered %j: the name kept as the address to dial, every answer beside it in the system's order, from one lookup with all",
    async (host, answers) => {
      answering(...answers);

      const result = await validateHostPort(host, 5432);

      expect(lookupMock).toHaveBeenCalledExactlyOnceWith(host, { all: true });
      expect(result).toEqual({
        host,
        port: 5432,
        resolvedAddress: host,
        resolvedAddresses: answers,
      });
    },
  );

  it.each(ANSWERS_OFF_LOOPBACK)(
    "validateUrl, %s: the whole name refused SSRF_BLOCKED naming no address, with a subject and without",
    async (_case, answers) => {
      answering(...answers);

      const bare = await expectVaultError(() => validateUrl(LOCALHOST_URL), ErrorCode.SSRF_BLOCKED);
      const named = await expectVaultError(
        () =>
          validateUrl(LOCALHOST_URL, undefined, {
            parts: echoField({ url: LOCALHOST_URL }, "url"),
          }),
        ErrorCode.SSRF_BLOCKED,
      );

      for (const answer of answers) {
        expectAbsent(bare.message, answer);
        expectAbsent(named.message, answer);
      }
      expect(bare.message).toBe(`SSRF blocked: localhost ${NOT_LOOPBACK}`);
      expect(named.message).toBe(`SSRF blocked: ${LOCALHOST_URL} ${NOT_LOOPBACK}`);
      expect(lookupMock).toHaveBeenCalledTimes(2);
    },
  );

  it.each(ANSWERS_OFF_LOOPBACK)(
    "validateHostPort, %s: the whole name refused SSRF_BLOCKED naming no address, with a subject and without",
    async (_case, answers) => {
      answering(...answers);

      const bare = await expectVaultError(
        () => validateHostPort("localhost", 5432),
        ErrorCode.SSRF_BLOCKED,
      );
      const named = await expectVaultError(
        () =>
          validateHostPort("localhost", 5432, { parts: echoField({ host: "localhost" }, "host") }),
        ErrorCode.SSRF_BLOCKED,
      );

      for (const answer of answers) {
        expectAbsent(bare.message, answer);
        expectAbsent(named.message, answer);
      }
      expect(bare.message).toBe(`SSRF blocked: localhost ${NOT_LOOPBACK}`);
      expect(named.message).toBe(`SSRF blocked: localhost ${NOT_LOOPBACK}`);
      expect(lookupMock).toHaveBeenCalledTimes(2);
    },
  );

  it.each<[string, () => Promise<unknown>]>([
    ["validateUrl", () => validateUrl(LOCALHOST_URL)],
    ["validateHostPort", () => validateHostPort("localhost", 5432)],
  ])(
    "%s: a lookup that answers no address is DNS_RESOLUTION_FAILED in today's words",
    async (_case, call) => {
      lookupMock.mockResolvedValue([]);

      const err = await expectVaultError(call, ErrorCode.DNS_RESOLUTION_FAILED);

      expect(err.message).toBe("DNS resolution failed for localhost: no addresses returned");
    },
  );

  it.each<[string, () => Promise<unknown>]>([
    ["validateUrl", () => validateUrl(LOCALHOST_URL)],
    ["validateHostPort", () => validateHostPort("localhost", 5432)],
  ])(
    "%s: a failed lookup is DNS_RESOLUTION_FAILED in today's words, its code a token",
    async (_case, call) => {
      lookupMock.mockRejectedValue(
        Object.assign(new Error(`getaddrinfo ENOTFOUND localhost ${NODE_TEXT}`), {
          code: "ENOTFOUND",
        }),
      );

      const err = await expectVaultError(call, ErrorCode.DNS_RESOLUTION_FAILED);

      expectAbsent(err.message, NODE_TEXT);
      expect(err.message).toBe("DNS resolution failed for localhost: ENOTFOUND");
    },
  );

  it.each<[string, () => Promise<unknown>, string]>([
    [
      "validateUrl, localhost. over https",
      () => validateUrl("https://localhost./v1"),
      "localhost.",
    ],
    [
      "validateUrl, foo.localhost over https",
      () => validateUrl("https://foo.localhost/v1"),
      "foo.localhost",
    ],
    ["validateHostPort, localhost.", () => validateHostPort("localhost.", 5432), "localhost."],
    [
      "validateHostPort, foo.localhost",
      () => validateHostPort("foo.localhost", 5432),
      "foo.localhost",
    ],
  ])(
    "%s: another name, looked up as any name and refused where it answers ::1, as a private answer",
    async (_case, call, name) => {
      answering("::1");

      const err = await expectVaultError(call, ErrorCode.SSRF_BLOCKED);

      expect(err.message).toBe(`SSRF blocked: ${name} resolves to a private/internal IP address`);
      expect(lookupMock).toHaveBeenCalledTimes(1);
      expect(lookupMock.mock.calls[0]?.[0]).toBe(name);
    },
  );

  it.each<[string, () => Promise<unknown>]>([
    ["validateUrl, http://127.0.0.1", () => validateUrl("http://127.0.0.1:8080/v1")],
    ["validateUrl, http://[::1]", () => validateUrl("http://[::1]:8080/v1")],
    ["validateHostPort, 127.0.0.1", () => validateHostPort("127.0.0.1", 5432)],
    ["validateHostPort, ::1", () => validateHostPort("::1", 5432)],
  ])(
    "%s: a loopback literal is approved with no lookup and no answer to pin",
    async (_case, call) => {
      answering(OFF_LOOPBACK);

      const result = await call();

      expect(lookupMock).toHaveBeenCalledTimes(0);
      expect((result as { resolvedAddresses?: string[] }).resolvedAddresses).toBeUndefined();
    },
  );
});

describe("loopbackBindAddress: a listener's bind on the name localhost takes its first answer, only where every answer is loopback", () => {
  beforeEach(() => {
    lookupMock.mockReset();
  });

  it.each([
    ["localhost", LOOPBACK_PAIR, "::1"],
    ["localhost", ["127.0.0.1", "::1"], "127.0.0.1"],
    ["LOCALHOST", ["127.0.0.1"], "127.0.0.1"],
    [" localhost ", ["::1"], "::1"],
    ["localhost", ["127.0.0.2", "::ffff:127.0.0.1"], "127.0.0.2"],
  ])(
    "%j answered %j binds %j, from one lookup of the trimmed, lower-cased name with all",
    async (host, answers, address) => {
      answering(...answers);

      const bind = await loopbackBindAddress(host);

      expect(bind).toEqual({ ok: true, address });
      expect(lookupMock).toHaveBeenCalledExactlyOnceWith("localhost", { all: true });
    },
  );

  it.each(ANSWERS_OFF_LOOPBACK)(
    "%s: no address, the reason not_loopback",
    async (_case, answers) => {
      answering(...answers);

      const bind = await loopbackBindAddress("localhost");

      expect(bind).toEqual({ ok: false, reason: "not_loopback" });
      expect(lookupMock).toHaveBeenCalledTimes(1);
    },
  );

  it("a lookup that fails is no address, the reason lookup_failed with the failure as thrown", async () => {
    const failure = Object.assign(new Error(`getaddrinfo ENOTFOUND localhost ${NODE_TEXT}`), {
      code: "ENOTFOUND",
    });
    lookupMock.mockRejectedValue(failure);

    const bind = await loopbackBindAddress("localhost");

    expect(bind).toEqual({ ok: false, reason: "lookup_failed", failure });
    expect(Object.is((bind as { failure?: unknown }).failure, failure)).toBe(true);
  });

  it("a lookup that answers nothing is no address, the reason lookup_failed without a failure", async () => {
    lookupMock.mockResolvedValue([]);

    const bind = await loopbackBindAddress("localhost");

    expect(bind).toEqual({ ok: false, reason: "lookup_failed", failure: undefined });
  });

  it.each([
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "::",
    "192.0.2.1",
    "vault.example",
    "localhost.",
    "foo.localhost",
  ])("any other host, %j, is bound as given with no lookup", async (host) => {
    answering(OFF_LOOPBACK);

    const bind = await loopbackBindAddress(host);

    expect(bind).toEqual({ ok: true, address: host });
    expect(lookupMock).toHaveBeenCalledTimes(0);
  });
});
