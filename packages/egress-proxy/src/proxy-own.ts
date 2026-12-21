import { METHODS } from "node:http";
import type { ProxyTarget } from "@harpoc/core";
import { VaultError, isValidHandle } from "@harpoc/shared";
import { findPlaceholder } from "./placeholder.js";
import type { Placement } from "./placeholder.js";
import { judgedTarget, parseTarget } from "./upstream.js";
import type { ParsedTarget } from "./upstream.js";

/** A request of the proxy's own, its shape admitted: the secret named by its handle, a check's `url` as the client wrote it. */
export type OwnRequest =
  | { kind: "response-headers"; handle: string }
  | { kind: "check"; handle: string; method: string; url: string };

/** A shape refused, in a fixed text, with the request's name where the line named one of the two. */
export type OwnRefusal = { refused: string; kind?: OwnRequest["kind"] };

/** The operation a row and a report name an own request by: never the client's text. */
export const OWN_OPERATION: Record<OwnRequest["kind"], string> = {
  "response-headers": "proxy response-headers",
  check: "proxy check",
};

const OWN_SEGMENT = ".harpoc";

const NOT_OWN =
  "Not a request of the proxy's own: GET /.harpoc/response-headers?secret=<handle> or GET /.harpoc/check?secret=<handle>&url=<absolute URL>[&method=<METHOD>]";
const NOT_GET = "The proxy's own requests are GET";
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

/** Each request's path and the parameters it takes, in the words of its refusal. */
const SHAPES: Record<OwnRequest["kind"], { path: string; takes: string[]; unknown: string }> = {
  "response-headers": {
    path: "/.harpoc/response-headers",
    takes: ["secret"],
    unknown: "/.harpoc/response-headers takes the parameter secret alone",
  },
  check: {
    path: "/.harpoc/check",
    takes: ["secret", "url", "method"],
    unknown: "/.harpoc/check takes the parameters secret, url and method alone",
  },
};

/** The methods a brokered request can carry: those node's HTTP parser delivers to a request handler, CONNECT being a tunnel's. */
const BROKERED_METHODS: ReadonlySet<string> = new Set(
  METHODS.filter((method) => method !== "CONNECT"),
);

/**
 * Whether a request line is the vault's own: an origin-form line whose raw
 * first path segment — up to the first `/` or `?`, as `parseTarget` cuts the
 * host segment — is exactly `.harpoc`, nothing decoded. The segment is outside
 * the host grammar, so `parseTarget` refuses such a line; an absolute-form line
 * is never own.
 */
export function isOwnRequestLine(rawUrl: string): boolean {
  if (!rawUrl.startsWith("/")) return false;
  const rest = rawUrl.slice(1);
  const end = rest.search(/[/?]/);
  return (end === -1 ? rest : rest.slice(0, end)) === OWN_SEGMENT;
}

/**
 * The shape of an own request: `GET /.harpoc/response-headers?secret=<handle>`
 * or `GET /.harpoc/check?secret=<handle>&url=<absolute URL>[&method=<METHOD>]`,
 * the method `GET` where none is given. Another name, another method, an
 * unknown or repeated parameter, a `secret` that is no handle — a placeholder
 * among them —, a `url` that is no absolute-form target or that holds a
 * position naming another secret, or two, and a `method` no brokered request
 * carries are refused, each in a fixed text naming nothing the client sent.
 */
export function parseOwnRequest(method: string, rawUrl: string): OwnRequest | OwnRefusal {
  const query = rawUrl.indexOf("?");
  const path = query === -1 ? rawUrl : rawUrl.slice(0, query);
  const kind: OwnRequest["kind"] | undefined =
    path === SHAPES["response-headers"].path
      ? "response-headers"
      : path === SHAPES.check.path
        ? "check"
        : undefined;
  if (kind === undefined) return { refused: NOT_OWN };
  const refused = (text: string): OwnRefusal => ({ refused: text, kind });
  if (method !== "GET") return refused(NOT_GET);

  const given = new Map<string, string>();
  for (const [name, value] of new URLSearchParams(query === -1 ? "" : rawUrl.slice(query + 1))) {
    if (!SHAPES[kind].takes.includes(name)) return refused(SHAPES[kind].unknown);
    if (given.has(name)) return refused(REPEATED);
    given.set(name, value);
  }
  const handle = given.get("secret");
  if (handle === undefined) return refused(NO_SECRET);
  if (!isValidHandle(handle)) return refused(NOT_HANDLE);
  if (kind === "response-headers") return { kind, handle };

  const url = given.get("url");
  if (url === undefined) return refused(NO_URL);
  const read = readCheckUrl(handle, url);
  if ("refused" in read) return refused(read.refused);
  const judged = given.get("method") ?? "GET";
  if (!BROKERED_METHODS.has(judged)) return refused(NOT_METHOD);
  return { kind, handle, method: judged, url };
}

/**
 * A check's `url` as an absolute-form request line is read, scanned as a
 * use's line is in its path and its query (`findPlaceholder`, no header, which
 * a check has none of), and the position it holds where it holds one naming
 * `handle`.
 */
function readCheckUrl(
  handle: string,
  url: string,
): { target: ParsedTarget; placement?: Placement } | { refused: string } {
  const parsed = parseTarget(url);
  if (!parsed.ok || parsed.target.form === "path") return { refused: NOT_ABSOLUTE };
  const scan = findPlaceholder({}, parsed.target.url);
  if (scan.outcome === "none") return { target: parsed.target };
  if (scan.outcome === "multiple") return { refused: TWO };
  if (scan.match.placeholder.handle !== handle) return { refused: OTHER };
  return { target: parsed.target, placement: scan.match.placement };
}

/** The target a check judges (`judgedTarget`): its `url` read again as `parseOwnRequest` read it; one that does not hold is the shape's `INVALID_INPUT`. */
export function checkTarget(check: Extract<OwnRequest, { kind: "check" }>): ProxyTarget {
  const read = readCheckUrl(check.handle, check.url);
  if ("refused" in read) throw VaultError.invalidInput(read.refused);
  return judgedTarget(check.method, read.target, read.placement);
}
