import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { OWN_OPERATION, checkTarget, isOwnRequestLine, parseOwnRequest } from "./proxy-own.js";

const HANDLE = "secret://gh-pat";
const SECRET = `secret=${encodeURIComponent(HANDLE)}`;
const READ = `/.harpoc/response-headers?${SECRET}`;
const TELEGRAM = "https://api.telegram.org/botharpoc:gh-pat/getMe";

/** A check line for `url`, the secret first, `extra` after the url. */
const checkLine = (url: string, extra = ""): string =>
  `/.harpoc/check?${SECRET}&url=${encodeURIComponent(url)}${extra}`;

const NOT_OWN =
  "Not a request of the proxy's own: GET /.harpoc/response-headers?secret=<handle> or GET /.harpoc/check?secret=<handle>&url=<absolute URL>[&method=<METHOD>]";
const NOT_GET = "The proxy's own requests are GET";
const READ_PARAMETERS = "/.harpoc/response-headers takes the parameter secret alone";
const CHECK_PARAMETERS = "/.harpoc/check takes the parameters secret, url and method alone";
const REPEATED = "A parameter of the proxy's own request is given more than once";
const NO_SECRET = "secret is required: a handle, secret://<name> or secret://<project>/<name>";
const NOT_HANDLE =
  "secret must be a handle, secret://<name> or secret://<project>/<name>, never a placeholder";
const NO_URL = "url is required: the absolute URL the request would be sent to";
const NOT_ABSOLUTE =
  "url must be an absolute http:// or https:// URL without credentials, as a request line would hold it";
const OTHER = "url holds a placeholder that does not name secret";
const TWO = "url holds more than one placeholder";
const NOT_METHOD =
  "method must be one a brokered request can carry: a method of node's HTTP parser, written as it is, but CONNECT";

describe("isOwnRequestLine", () => {
  it.each([
    "/.harpoc",
    "/.harpoc/",
    "/.harpoc?secret=x",
    "/.harpoc/check",
    `/.harpoc/response-headers?${SECRET}`,
    "/.harpoc/no-such-name/deeper",
  ])("%s: an origin-form line whose raw first segment is .harpoc is own", (line) => {
    expect(isOwnRequestLine(line)).toBe(true);
  });

  it.each([
    "/api.example.com/.harpoc/check",
    "/127.0.0.1:8443/.harpoc/response-headers",
    "http://127.0.0.1:8080/.harpoc/check",
    "https://api.example.com/.harpoc/check",
    "/_harpoc/check",
    "/.HARPOC/check",
    "/%2Eharpoc/check",
    "/%2eharpoc/check",
    "/.harpoc.example.com/check",
    "/.harpocx/check",
    "//.harpoc/check",
    ".harpoc/check",
    "*",
    "",
  ])(
    "%s: a line whose raw first segment is not exactly .harpoc, or no origin form, is not",
    (line) => {
      expect(isOwnRequestLine(line)).toBe(false);
    },
  );
});

describe("OWN_OPERATION", () => {
  it("names each request by one fixed string", () => {
    expect(OWN_OPERATION).toStrictEqual({
      "response-headers": "proxy response-headers",
      check: "proxy check",
    });
  });
});

describe("parseOwnRequest", () => {
  it.each([
    ["the read", READ, { kind: "response-headers", handle: HANDLE }],
    [
      "the read of a project's secret, its handle written raw",
      "/.harpoc/response-headers?secret=secret://team/gh-pat",
      { kind: "response-headers", handle: "secret://team/gh-pat" },
    ],
    [
      "the check, GET where no method is given",
      checkLine("https://api.example.com/v1/x?q=1"),
      { kind: "check", handle: HANDLE, method: "GET", url: "https://api.example.com/v1/x?q=1" },
    ],
    [
      "the check with a method, its parameters in any order",
      `/.harpoc/check?method=PATCH&url=${encodeURIComponent("http://127.0.0.1:8080/a")}&${SECRET}`,
      { kind: "check", handle: HANDLE, method: "PATCH", url: "http://127.0.0.1:8080/a" },
    ],
    [
      "the check of a url whose path position names the secret",
      checkLine(TELEGRAM),
      { kind: "check", handle: HANDLE, method: "GET", url: TELEGRAM },
    ],
    [
      "the check of a url whose query position names the secret",
      checkLine("https://api.example.com/x?key=harpoc:gh-pat"),
      {
        kind: "check",
        handle: HANDLE,
        method: "GET",
        url: "https://api.example.com/x?key=harpoc:gh-pat",
      },
    ],
    [
      "the check with a method of node's parser beyond the common ones",
      checkLine("https://api.example.com/x", "&method=PROPFIND"),
      { kind: "check", handle: HANDLE, method: "PROPFIND", url: "https://api.example.com/x" },
    ],
    [
      "the check with a method that holds a dash",
      checkLine("https://api.example.com/x", "&method=M-SEARCH"),
      { kind: "check", handle: HANDLE, method: "M-SEARCH", url: "https://api.example.com/x" },
    ],
  ])("%s is taken", (_title, line, request) => {
    expect(parseOwnRequest("GET", line)).toStrictEqual(request);
  });

  it.each([
    ["the name .harpoc alone", "/.harpoc"],
    ["the name .harpoc/ alone", `/.harpoc/?${SECRET}`],
    ["another name", `/.harpoc/other?${SECRET}`],
    ["a name with a trailing slash", `/.harpoc/check/?${SECRET}&url=https%3A%2F%2Fa.example%2F`],
    ["a name in another case", `/.harpoc/Response-Headers?${SECRET}`],
    ["a name with a segment after it", `/.harpoc/response-headers/x?${SECRET}`],
  ])("%s is refused without a name to report", (_title, line) => {
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: NOT_OWN });
  });

  it.each([
    ["POST", READ, "response-headers"],
    ["HEAD", READ, "response-headers"],
    ["PUT", checkLine("https://api.example.com/"), "check"],
    ["DELETE", checkLine("https://api.example.com/"), "check"],
  ] as const)("%s to %s is refused, the name reported", (method, line, kind) => {
    expect(parseOwnRequest(method, line)).toStrictEqual({ refused: NOT_GET, kind });
  });

  it.each([
    [
      "the read with a url",
      `${READ}&url=https%3A%2F%2Fa.example%2F`,
      READ_PARAMETERS,
      "response-headers",
    ],
    ["the read with a method", `${READ}&method=GET`, READ_PARAMETERS, "response-headers"],
    ["the read with a stray parameter", `${READ}&x=1`, READ_PARAMETERS, "response-headers"],
    ["the read with a nameless parameter", `${READ}&=1`, READ_PARAMETERS, "response-headers"],
    [
      "the check with a stray parameter",
      checkLine("https://a.example/", "&secret2=x"),
      CHECK_PARAMETERS,
      "check",
    ],
    [
      "the check with a header parameter",
      checkLine("https://a.example/", "&header=x"),
      CHECK_PARAMETERS,
      "check",
    ],
  ] as const)("an unknown parameter is refused: %s", (_title, line, text, kind) => {
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: text, kind });
  });

  it.each([
    ["secret in the read", `${READ}&secret=secret%3A%2F%2Fother`, "response-headers"],
    ["secret, the same twice", `${READ}&${SECRET}`, "response-headers"],
    ["secret in the check", checkLine("https://a.example/", `&${SECRET}`), "check"],
    ["url", checkLine("https://a.example/", "&url=https%3A%2F%2Fb.example%2F"), "check"],
    ["method", checkLine("https://a.example/", "&method=GET&method=GET"), "check"],
  ] as const)("a repeated parameter is refused: %s", (_title, line, kind) => {
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: REPEATED, kind });
  });

  it.each([
    ["a bare placeholder", "harpoc:gh-pat"],
    ["a project placeholder", "harpoc://team/gh-pat"],
    ["a bare name", "gh-pat"],
    ["an empty value", ""],
    ["a handle in another case", "SECRET://gh-pat"],
    ["a handle with a third segment", "secret://team/gh/pat"],
    ["a handle with a space", "secret://gh pat"],
  ])("a secret that is no handle is refused: %s", (_title, value) => {
    const line = `/.harpoc/response-headers?secret=${encodeURIComponent(value)}`;
    expect(parseOwnRequest("GET", line)).toStrictEqual({
      refused: NOT_HANDLE,
      kind: "response-headers",
    });
    const check = `/.harpoc/check?secret=${encodeURIComponent(value)}&url=https%3A%2F%2Fa.example%2F`;
    expect(parseOwnRequest("GET", check)).toStrictEqual({ refused: NOT_HANDLE, kind: "check" });
  });

  it.each([
    ["the read without a query", "/.harpoc/response-headers", "response-headers"],
    ["the read with an empty query", "/.harpoc/response-headers?", "response-headers"],
    ["the check with a url alone", "/.harpoc/check?url=https%3A%2F%2Fa.example%2F", "check"],
  ] as const)("no secret is refused: %s", (_title, line, kind) => {
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: NO_SECRET, kind });
  });

  it.each([
    ["a secret alone", `/.harpoc/check?${SECRET}`],
    ["a secret and a method", `/.harpoc/check?${SECRET}&method=POST`],
  ])("a check without a url is refused: %s", (_title, line) => {
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: NO_URL, kind: "check" });
  });

  it.each([
    ["the base-URL form", "/api.example.com/v1/x"],
    ["a bare host and path", "api.example.com/v1/x"],
    ["a scheme-relative url", "//api.example.com/v1/x"],
    ["another scheme", "ftp://api.example.com/x"],
    ["credentials in the url", "https://user:pw@api.example.com/x"],
    ["an empty url", ""],
  ])("a url that is no absolute-form target is refused: %s", (_title, url) => {
    expect(parseOwnRequest("GET", checkLine(url))).toStrictEqual({
      refused: NOT_ABSOLUTE,
      kind: "check",
    });
  });

  it.each([
    ["another secret's", "https://api.telegram.org/botharpoc:other/getMe", OTHER, HANDLE],
    ["the bare name of a project's secret", TELEGRAM, OTHER, "secret://team/gh-pat"],
    ["two, both of the secret", "https://a.example/harpoc:gh-pat/botharpoc:gh-pat", TWO, HANDLE],
  ])("a url whose path position is %s is refused", (_title, url, text, handle) => {
    const line = `/.harpoc/check?secret=${encodeURIComponent(handle)}&url=${encodeURIComponent(url)}`;
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: text, kind: "check" });
  });

  it.each([
    ["empty", ""],
    ["with a space", "G ET"],
    ["with a line break", "GET\r\n"],
    ["in parentheses", "(GET)"],
    ["with a slash", "GET/1"],
    ["in lower case", "get"],
    ["in mixed case", "Get"],
    ["a token no parser method spells", "FOO"],
    ["CONNECT, a tunnel's", "CONNECT"],
  ])("a method no brokered request carries is refused: %s", (_title, method) => {
    const line = checkLine("https://a.example/", `&method=${encodeURIComponent(method)}`);
    expect(parseOwnRequest("GET", line)).toStrictEqual({ refused: NOT_METHOD, kind: "check" });
  });
});

describe("parseOwnRequest: the url scanned in its path and its query as a use's line is", () => {
  it.each([
    ["a query position naming another secret", "https://a.example/x?key=harpoc:other", OTHER],
    [
      "a query position naming a project's secret",
      "https://a.example/x?key=harpoc://team/gh-pat",
      OTHER,
    ],
    ["a path position and a query position", `${TELEGRAM}?offset=harpoc:gh-pat`, TWO],
    ["two query positions", "https://a.example/x?a=harpoc:gh-pat&b=harpoc:gh-pat", TWO],
  ])("%s is refused", (_title, url, text) => {
    expect(parseOwnRequest("GET", checkLine(url))).toStrictEqual({ refused: text, kind: "check" });
  });

  it("a query position naming the secret is judged as a query placement: no path prefix", () => {
    expect(
      checkTarget({
        kind: "check",
        handle: HANDLE,
        method: "GET",
        url: "https://a.example/v1/x?key=harpoc:gh-pat",
      }),
    ).toStrictEqual({ method: "GET", origin: "https://a.example", path: "/v1/x" });
  });
});

describe("checkTarget", () => {
  it.each([
    [
      "an https url: the origin and the path, no plain reading",
      "https://api.example.com/v1/x?q=1",
      { method: "GET", origin: "https://api.example.com", path: "/v1/x" },
    ],
    [
      "a plain loopback url at a written port: its plain reading beside the TLS one",
      "http://127.0.0.1:8080/a?b=1",
      {
        method: "GET",
        origin: "https://127.0.0.1:8080",
        path: "/a",
        plainOrigin: "http://127.0.0.1:8080",
      },
    ],
    [
      "a plain loopback url at no port: the TLS reading at 443, the plain one at 80",
      "http://[::1]/a",
      { method: "GET", origin: "https://[::1]", path: "/a", plainOrigin: "http://[::1]" },
    ],
    [
      "a path position: its prefix",
      TELEGRAM,
      {
        method: "GET",
        origin: "https://api.telegram.org",
        path: "/botharpoc:gh-pat/getMe",
        pathPrefix: "bot",
      },
    ],
  ])("%s", (_title, url, target) => {
    expect(checkTarget({ kind: "check", handle: HANDLE, method: "GET", url })).toStrictEqual(
      target,
    );
  });

  it("the check's method is the judged one", () => {
    expect(
      checkTarget({ kind: "check", handle: HANDLE, method: "DELETE", url: "https://a.example/x" }),
    ).toStrictEqual({ method: "DELETE", origin: "https://a.example", path: "/x" });
  });

  it("a url parseOwnRequest would refuse is the shape's INVALID_INPUT", async () => {
    const err = await expectVaultError(
      () => checkTarget({ kind: "check", handle: HANDLE, method: "GET", url: "/api.example.com/" }),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(NOT_ABSOLUTE);
  });
});
