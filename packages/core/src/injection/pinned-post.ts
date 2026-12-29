import { MAX_HTTP_RESPONSE_BYTES, readBodyCapped } from "@harpoc/shared";
import { Agent, fetch as undiciFetch } from "undici";
import type { Response as UndiciResponse } from "undici";
import { wipeBuffer } from "../crypto/random.js";
import { createPinnedLookup } from "./http-injector.js";
import { TlsWitness, vaultConnector } from "./pq-tls.js";
import type { ValidatedUrl } from "./url-validator.js";

export interface PinnedAnswer {
  status: number;
  text: string | undefined;
}

/**
 * One POST that connects only to the addresses `validateUrl` approved. It
 * rejects only where no answer's head arrived: with a `VaultError`, always
 * `PQ_KEY_EXCHANGE_REQUIRED`, where `tls.pqKeyExchange` could not be met, else
 * with the failure as undici threw it. A `3xx`'s body is cancelled unread, and
 * a body whose read fails or passes `MAX_HTTP_RESPONSE_BYTES` answers
 * `text: undefined`.
 */
export async function pinnedPost(
  validated: ValidatedUrl,
  request: { headers: Record<string, string>; body: string },
  timeoutMs: number,
  tls: { pqKeyExchange: boolean; witness?: TlsWitness } = { pqKeyExchange: false },
): Promise<PinnedAnswer> {
  const pins = new Map<string, string[]>();
  if (validated.resolvedAddresses) {
    pins.set(validated.url.hostname.toLowerCase(), validated.resolvedAddresses);
  }
  const { pqKeyExchange, witness = new TlsWitness() } = tls;
  const dispatcher = new Agent({
    connect: vaultConnector({ lookup: createPinnedLookup(pins) }, { pqKeyExchange, witness }),
  });
  try {
    const response = await undiciFetch(validated.url, {
      method: "POST",
      headers: request.headers,
      body: request.body,
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "manual",
      dispatcher,
    });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      return { status: response.status, text: undefined };
    }
    return { status: response.status, text: await bodyText(response) };
  } catch (err) {
    // The connector has judged the handshake: an alert that comes later is no refusal of the exchange.
    throw witness.refusal() ?? err;
  } finally {
    // Only after the read: a dispatcher destroyed during it fails the read
    // with `UND_ERR_DESTROYED`.
    await dispatcher.destroy();
  }
}

async function bodyText(response: UndiciResponse): Promise<string | undefined> {
  try {
    const read = await readBodyCapped(
      response.body as ReadableStream<Uint8Array> | null,
      MAX_HTTP_RESPONSE_BYTES,
      { zeroChunks: true },
    );
    if (!read.ok) return undefined;
    try {
      // A leading byte order mark is dropped, as `response.json()` drops it.
      return new TextDecoder().decode(read.bytes);
    } finally {
      wipeBuffer(read.bytes);
    }
  } catch {
    return undefined;
  }
}

/** The JSON object a token answer's text holds; `undefined` for any other text. */
export function answerObject(text: string | undefined): Record<string, unknown> | undefined {
  if (text === undefined) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return undefined;
  }
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

const MAX_ANSWER_SECONDS = 2_147_483_647;
const ANSWER_DIGITS = /^[0-9]{1,10}$/;

/**
 * The whole seconds an answer's `expires_in` or `interval` holds: a number
 * above zero, floored, or a text of one to ten ASCII digits, from 1 to
 * 2 147 483 647; `undefined` for any other value.
 */
export function answerSeconds(value: unknown): number | undefined {
  const seconds =
    typeof value === "number"
      ? Math.floor(value)
      : typeof value === "string" && ANSWER_DIGITS.test(value)
        ? Number(value)
        : undefined;
  return seconds !== undefined && seconds >= 1 && seconds <= MAX_ANSWER_SECONDS
    ? seconds
    : undefined;
}
