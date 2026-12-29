import { isArrayBuffer } from "node:util/types";
import { ErrorCode, VaultError, vaultText } from "@harpoc/shared";
import { Agent, FormData, Request as UndiciRequest, fetch as undiciFetch } from "undici";
import type { RequestInit as UndiciRequestInit } from "undici";
import { vaultConnector } from "./pq-tls.js";

/**
 * A `fetch` that takes no proxy of the environment: undici's own sends whatever is handed no
 * `dispatcher` through its global one, which follows `NODE_USE_ENV_PROXY`. A `dispatcher` of the
 * caller's is not taken either, since it would lose the requirement. It pins no address.
 *
 * Under `pqKeyExchange` a refused exchange rejects with the `VaultError` `PQ_KEY_EXCHANGE_REQUIRED`
 * itself, not with undici's `TypeError` around it; on a Node without the groups the call of
 * `vaultFetch` throws it.
 *
 * As `body` it takes a text, an `ArrayBuffer` or a view of one, a `URLSearchParams`, a `Blob`, a
 * stream or another async iterable, an async generator for example, of `Uint8Array` chunks, or a
 * `FormData` of undici's, of which node's own is another class. A chunk that is another view undici
 * sends cut, and it is not refused. Any other body, a `Request` of node's own in place of the URL
 * and an init that is no object reject with `INVALID_INPUT` before a dial.
 */
export function vaultFetch(options?: { pqKeyExchange?: boolean }): typeof fetch {
  const dispatcher = new Agent({
    connect: vaultConnector({}, { pqKeyExchange: options?.pqKeyExchange ?? false }),
  });
  const send = async (
    input: string | URL | UndiciRequest,
    init?: UndiciRequestInit | null,
  ): Promise<unknown> => {
    if ((input as unknown) instanceof Request && !(input instanceof UndiciRequest)) {
      throw VaultError.invalidInput(vaultText`vaultFetch takes a URL, not a Request of node's own`);
    }
    const members = init ?? {};
    if (Object(members) !== members) {
      throw VaultError.invalidInput(vaultText`vaultFetch takes a request's options as an object`);
    }
    const { body } = members;
    if (!isSentAsItIs(body)) {
      throw VaultError.invalidInput(
        vaultText`vaultFetch cannot send this body: it takes a text, an ArrayBuffer or a view of one, a URLSearchParams, a Blob, a stream or a FormData of undici's`,
      );
    }
    try {
      return await undiciFetch(input, readThrough(members, { body, dispatcher }));
    } catch (err) {
      throw connectorRefusal(err) ?? err;
    }
  };
  return send as typeof fetch;
}

/**
 * The kinds are named that undici sends as they are, since it writes every other value as its
 * `String(…)`, `[object FormData]`, and the server answers that as any body.
 */
function isSentAsItIs(body: unknown): boolean {
  if (body === undefined || body === null || typeof body === "string") return true;
  if (typeof body !== "object") return false;
  return (
    isArrayBuffer(ArrayBuffer.isView(body) ? body.buffer : body) ||
    body instanceof URLSearchParams ||
    body instanceof Blob ||
    isUndiciFormData(body) ||
    typeof (body as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === "function"
  );
}

/** By its brand, as undici asks: a `Proxy` around one is an `instanceof` and goes out as a text. */
function isUndiciFormData(body: object): boolean {
  try {
    FormData.prototype.has.call(body, "");
    return true;
  } catch {
    return false;
  }
}

/**
 * Read through, not spread: a spread drops every member the init inherits, all of them where it is a
 * `Request`, and a `GET` without a body would go out in silence. What `own` holds is not read again:
 * a getter can answer another body than the one judged.
 */
function readThrough(init: UndiciRequestInit, own: UndiciRequestInit): UndiciRequestInit {
  return new Proxy<UndiciRequestInit>(
    {},
    { get: (_none, name): unknown => Reflect.get(Object.hasOwn(own, name) ? own : init, name) },
  );
}

/**
 * undici names what its connector answered for this request's dial as the failure's `cause`. A
 * witness of the `Agent` would keep an earlier request's refusal, and the shape of a raw error can
 * come over an exchange that was agreed to.
 */
function connectorRefusal(err: unknown): VaultError | undefined {
  const cause = err instanceof Error ? err.cause : undefined;
  return cause instanceof VaultError && cause.code === ErrorCode.PQ_KEY_EXCHANGE_REQUIRED
    ? cause
    : undefined;
}
