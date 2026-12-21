import type { IncomingHttpHeaders } from "node:http";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { withOwnBytes } from "@harpoc/core";
import { parsePlaceholder, pathSegmentMatch } from "./placeholder.js";
import type { Placement } from "./placeholder.js";

export interface SwapRequest {
  /** The client's request headers as node delivers them (`req.headers`). */
  headers: IncomingHttpHeaders;
  /** The upstream target. */
  url: URL;
}

export interface SwapResult {
  /** A null-prototype copy of the request headers with the credential at the placement. */
  headers: Record<string, string | string[]>;
  /** A copy of the target with the credential at a query or path placement. */
  url: URL;
  /**
   * The value and, where it differs, the form it took on the wire (the
   * basic-auth base64, the serialized query value) or, for a path placement,
   * its `encodeURIComponent` form — fresh copies for
   * `createRedactingTransform`, which the caller zero-fills.
   */
  needles: Uint8Array[];
}

/**
 * Put the credential where the placeholder stood, with the bytes the HTTP
 * injector's `applyInjectionConfig` sends for the same placement (the `token`
 * scheme, which the injector has no placement for, kept as the client spelled it) — basic auth
 * as `base64(<user>:<value>)` with the client's own user, a query value
 * serialized as `URLSearchParams` serializes it — and leave every other
 * header and query component as the client sent it. A path placement, which
 * the injector has none of, writes the value into its segment after the
 * prefix as it stands, only where it is path-safe (`assertPathSafe`). The request is not
 * modified; no refusal names the value.
 */
export function swapCredential(
  request: SwapRequest,
  placement: Placement,
  value: Uint8Array,
): SwapResult {
  const valueStr = Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("utf8");
  const headers = copyHeaders(request.headers);
  const url = new URL(request.url);
  let wire: string | undefined;
  switch (placement.type) {
    case "bearer":
      assertHeaderSafe(valueStr);
      headers["authorization"] = `${placement.scheme ?? "Bearer"} ${valueStr}`;
      break;
    case "basic_auth":
      wire = withOwnBytes(`${placement.user}:${valueStr}`, "utf8", (pair) =>
        pair.toString("base64"),
      );
      headers["authorization"] = `Basic ${wire}`;
      break;
    case "header":
      assertHeaderSafe(valueStr);
      headers[placement.header_name] = valueStr;
      break;
    case "query":
      wire = new URLSearchParams([["", valueStr]]).toString().slice(1);
      url.search = replaceQueryValue(url.search, placement.query_param, wire);
      break;
    case "path":
      assertPathSafe(placement.prefix, valueStr);
      url.pathname = replacePathSegment(url.pathname, placement.prefix, valueStr);
      wire = encodeURIComponent(valueStr);
      break;
  }
  // The copies are made once every refusal has passed: a refused swap leaves none behind.
  const needles: Uint8Array[] = [Buffer.from(valueStr, "utf8")];
  if (wire !== undefined && wire !== valueStr) needles.push(Buffer.from(wire, "latin1"));
  return { headers, url, needles };
}

function copyHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
  const copy = Object.create(null) as Record<string, string | string[]>;
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined) copy[name] = value;
  }
  return copy;
}

function assertHeaderSafe(valueStr: string): void {
  if (/[\r\n\0]/.test(valueStr)) {
    throw new VaultError(
      ErrorCode.INVALID_INJECTION_CONFIG,
      "the secret value cannot be placed in a header: it contains CR, LF or NUL",
    );
  }
}

/** What a path segment may take as it stands: RFC 3986's `pchar` without its percent-encoding. */
const PATH_SAFE = /^[A-Za-z0-9\-._~!$&'()*+,;=:@]+$/;

/** A value outside the class, an empty one, and one whose segment — the prefix and the value together — reads `.` or `..`, which the URL parser would resolve. */
function assertPathSafe(prefix: string, valueStr: string): void {
  const segment = `${prefix}${valueStr}`;
  if (!PATH_SAFE.test(valueStr) || segment === "." || segment === "..") {
    throw new VaultError(
      ErrorCode.INVALID_INJECTION_CONFIG,
      "the secret value cannot be placed in a path segment",
    );
  }
}

/** The segment `pathSegmentMatch` reads as a placement of `prefix`, written as `<prefix><value>`. */
function replacePathSegment(pathname: string, prefix: string, valueStr: string): string {
  const segments = pathname.split("/");
  const index = segments.findIndex((segment) => {
    const placement = pathSegmentMatch(segment)?.placement;
    return placement?.type === "path" && placement.prefix === prefix;
  });
  if (index === -1) {
    throw new VaultError(
      ErrorCode.INVALID_INJECTION_CONFIG,
      "the path carries no placeholder segment",
    );
  }
  segments[index] = `${prefix}${valueStr}`;
  return segments.join("/");
}

function replaceQueryValue(search: string, param: string, encoded: string): string {
  const components = search.slice(1).split("&");
  const index = components.findIndex((component) => {
    const [entry] = new URLSearchParams("?" + component);
    return entry !== undefined && entry[0] === param && parsePlaceholder(entry[1]) !== null;
  });
  if (index === -1) {
    throw new VaultError(
      ErrorCode.INVALID_INJECTION_CONFIG,
      `query parameter ${param} carries no placeholder`,
    );
  }
  const component = components[index] as string;
  const equals = component.indexOf("=");
  components[index] = `${equals === -1 ? component : component.slice(0, equals)}=${encoded}`;
  return `?${components.join("&")}`;
}
