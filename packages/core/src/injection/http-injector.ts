import type { LookupAddress } from "node:dns";
import { isIP } from "node:net";
import type {
  CappedBodyRead,
  FollowRedirects,
  HttpMethod,
  HttpResult,
  InjectionConfig,
  ResponseMode,
} from "@harpoc/shared";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  ErrorCode,
  MAX_HTTP_RESPONSE_BYTES,
  VaultError,
  contentLengthExceeds,
  echoField,
  readBodyCapped,
  remoteCodeOf,
  vaultText,
} from "@harpoc/shared";
import { Agent, fetch as undiciFetch } from "undici";
import type { Response as UndiciResponse } from "undici";
import type { AuditAttribution } from "../audit/attribution.js";
import { withAttribution } from "../audit/attribution.js";
import type { AuditLogger } from "../audit/audit-logger.js";
import { isRecordedRefusal } from "../audit/unwritten-row.js";
import { textOf, withOwnBytes } from "../crypto/plaintext.js";
import { wipeBuffer } from "../crypto/random.js";
import { matchesUrlAllowlist } from "./allowlist.js";
import { passError } from "./error-pass.js";
import {
  mapStringLeavesTracked,
  outside,
  redactSecretEncodings,
  redactValuesTracked,
} from "./output-sanitizer.js";
import { TlsWitness, vaultConnector } from "./pq-tls.js";
import type { ValidatedHostPort } from "./url-validator.js";
import { validateUrl } from "./url-validator.js";

type PinnedLookup = (
  hostname: string,
  options: { all?: boolean; family?: number | string },
  callback: (
    err: NodeJS.ErrnoException | null,
    address: string | LookupAddress[],
    family?: number,
  ) => void,
) => void;

/**
 * Connection-time DNS lookup that serves only the addresses the pre-flight
 * validation approved. Pinning at the socket layer keeps the URL's hostname
 * intact, so the Host header and TLS SNI/certificate validation are untouched
 * while the connection cannot be re-resolved to an attacker-controlled address
 * between validation and connect (DNS-rebinding TOCTOU). A name without a pin
 * fails `ENOTFOUND` as an empty pin does, never asking the system resolver: a
 * name that reaches a dial unjudged fails there.
 */
export function createPinnedLookup(pins: ReadonlyMap<string, readonly string[]>): PinnedLookup {
  return (hostname, options, callback) => {
    const pinned = pins.get(hostname.toLowerCase()) ?? [];
    const requestedFamily = typeof options.family === "number" ? options.family : 0;
    const entries = pinned
      .map((address) => ({ address, family: isIP(address) }))
      .filter(
        (entry) =>
          entry.family !== 0 && (requestedFamily === 0 || entry.family === requestedFamily),
      );
    if (entries.length === 0) {
      const err: NodeJS.ErrnoException = new Error(
        `No pinned address of family ${requestedFamily} for ${hostname}`,
      );
      err.code = "ENOTFOUND";
      callback(err, []);
      return;
    }
    if (options.all) {
      callback(null, entries);
    } else {
      const first = entries[0] as { address: string; family: number };
      callback(null, first.address, first.family);
    }
  };
}

/**
 * The lookup a database driver or a mail client dials `resolvedAddress`
 * through: the name `localhost` served its judged answers, any other name
 * `ENOTFOUND`. An address literal never asks it.
 */
export function pinnedHostLookup(validated: ValidatedHostPort): PinnedLookup {
  const pins = new Map<string, readonly string[]>();
  if (validated.resolvedAddresses !== undefined) {
    pins.set(validated.resolvedAddress.toLowerCase(), validated.resolvedAddresses);
  }
  return createPinnedLookup(pins);
}

/**
 * Applies an `injectionConfigSchema` credential to a request: `bearer`/
 * `basic_auth` set the `Authorization` header, `header` sets a named header,
 * `query` sets a URL search param (mutating `url` in place — `URL` objects are
 * mutable, and every caller already holds its own copy). Shared verbatim
 * between the HTTP and WebSocket injectors (the latter applies it at the
 * upgrade handshake) so the bearer/header/query/basic_auth placement logic has
 * exactly one implementation.
 */
export function applyInjectionConfig(
  url: URL,
  headers: Record<string, string>,
  injection: InjectionConfig,
  secretValue: Uint8Array,
): { url: string; headers: Record<string, string> } {
  const outHeaders = { ...headers };
  const valueStr = textOf(secretValue);

  switch (injection.type) {
    case "bearer":
      outHeaders["Authorization"] = `Bearer ${valueStr}`;
      break;
    case "basic_auth":
      // RFC 7617: value is expected to be "user:password", base64-encoded as-is
      outHeaders["Authorization"] =
        `Basic ${withOwnBytes(valueStr, "utf8", (bytes) => bytes.toString("base64"))}`;
      break;
    case "header":
      if (!injection.header_name) {
        throw new VaultError(
          ErrorCode.INVALID_INJECTION_CONFIG,
          vaultText`header_name required for header injection`,
        );
      }
      if (injection.header_name === "__proto__") {
        throw new VaultError(
          ErrorCode.INVALID_INJECTION_CONFIG,
          vaultText`header_name must not be __proto__`,
        );
      }
      outHeaders[injection.header_name] = valueStr;
      break;
    case "query":
      if (!injection.query_param) {
        throw new VaultError(
          ErrorCode.INVALID_INJECTION_CONFIG,
          vaultText`query_param required for query injection`,
        );
      }
      url.searchParams.set(injection.query_param, valueStr);
      break;
  }

  return { url: url.toString(), headers: outHeaders };
}

export interface HttpInjectorRequest {
  method: HttpMethod;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  responseMode?: ResponseMode;
  responseHeaderAllowlist?: string[];
  /**
   * The secret's URL allowlist (deny-by-default: an empty list refuses every
   * hop). The engine validates the initial URL before injection; the injector
   * re-validates every redirect hop against the same patterns, so a redirect
   * can never carry the request to a non-allowlisted target — whichever
   * follow_redirects mode is active.
   */
  urlAllowlist?: string[];
  /** A private CA (PEM) the per-call dispatcher trusts — and the only one it trusts — for this request and its redirects; the default store is replaced for that dispatcher — `http.ca_pem`. */
  caPem?: string;
  /** The policy's `pq_key_exchange`: every connection of the request, a redirect hop's too, needs TLS 1.3 with a hybrid post-quantum key exchange. */
  pqKeyExchange?: boolean;
}

/** Scrub the secret value and its encodings from an HTTP result (I2a); true when anything changed. */
function redactHttpResult(result: HttpResult, valueStr: string): boolean {
  let changed = false;
  if (result.body) {
    const out = redactSecretEncodings(result.body, valueStr);
    changed = changed || out !== result.body;
    result.body = out;
  }
  if (result.headers) {
    const walked = mapStringLeavesTracked(
      result.headers,
      (text) => redactSecretEncodings(text, valueStr),
      0,
    );
    if (walked.changed) {
      result.headers = walked.value as Record<string, string>;
      changed = true;
    }
  }
  return changed;
}

/**
 * Executes HTTP requests with injected credentials.
 * The secret value is injected at the execution layer and never returned to the LLM.
 */
export class HttpInjector {
  constructor(private readonly auditLogger: AuditLogger | null) {}

  async executeWithSecret(
    request: HttpInjectorRequest,
    secretValue: Uint8Array,
    injection: InjectionConfig,
    followRedirects: FollowRedirects = "same-origin",
    secretId?: string,
    attribution?: AuditAttribution,
    signal?: AbortSignal,
  ): Promise<HttpResult> {
    const tls = { pqKeyExchange: request.pqKeyExchange ?? false, witness: new TlsWitness() };
    try {
      const target = echoField(request, "url");
      // Validate URL (includes DNS rebinding check)
      const validated = await validateUrl(request.url, undefined, { parts: target });
      if (signal?.aborted) throw VaultError.vaultLocked();
      const url = validated.url;

      // Build headers + inject credential (bearer/header/query/basic_auth),
      // shared verbatim with the WebSocket injector.
      const { url: finalUrl, headers } = applyInjectionConfig(
        url,
        { ...request.headers },
        injection,
        secretValue,
      );

      // DNS-rebinding TOCTOU protection: every request connects through a
      // dispatcher whose connection-time lookup serves only the addresses the
      // pre-flight validation approved (redirect hops register their own pins
      // after re-validation). An address literal needs no pin; the name
      // `localhost` is pinned to its loopback answers.
      const pins = new Map<string, string[]>();
      if (validated.resolvedAddresses) {
        pins.set(url.hostname.toLowerCase(), validated.resolvedAddresses);
      }
      const timeoutMs = request.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
      // `timeout`: the abort below cannot reach an in-flight connect, so
      // undici's connector keeps a half-open socket until its own timer
      // fires (10 s by default); bound to the budget it releases the socket
      // at `timeoutMs`.
      const dispatcher = new Agent({
        connect: vaultConnector(
          {
            lookup: createPinnedLookup(pins),
            timeout: timeoutMs,
            ...(request.caPem === undefined ? {} : { ca: request.caPem }),
          },
          tls,
        ),
      });

      let fetched: { response: HttpResult; originRedacted: boolean };
      try {
        fetched = await this.fetchWithRedirects(
          finalUrl,
          request.method,
          headers,
          request.body,
          timeoutMs,
          followRedirects,
          injection,
          request.responseMode ?? "filtered",
          request.responseHeaderAllowlist ?? [],
          request.urlAllowlist ?? [],
          pins,
          dispatcher,
          [textOf(secretValue)],
          tls.pqKeyExchange,
        );
      } finally {
        // destroy(), not close(): the abort at `timeoutMs` settles the fetch
        // but does not reach undici's connector, and close() waited for that
        // pending connect — a stalled connect settled the use ~10 s late. The
        // dispatcher is per-call and the response body is read, cancelled or
        // errored by now — nothing is left to drain.
        await dispatcher.destroy();
      }
      const { response } = fetched;

      // Value + encodings redaction (I2a) — the injector's own, so the flag
      // lands on the row it writes; skipped only under the policy-gated
      // `full` opt-out.
      let sanitized = fetched.originRedacted;
      if ((request.responseMode ?? "filtered") !== "full") {
        const valueStr = textOf(secretValue);
        if (valueStr.length > 0) sanitized = redactHttpResult(response, valueStr) || sanitized;
      }

      const unread = response.error !== undefined;
      this.auditLogger?.log(
        withAttribution(
          {
            eventType: "secret.use",
            secretId,
            detail: {
              context: "http",
              method: request.method,
              url: request.url,
              status: response.status,
              ...(unread ? { error: response.error } : {}),
              injection_type: injection.type,
              response_mode: request.responseMode ?? "filtered",
              ...(request.caPem === undefined ? {} : { ca_pinned: true }),
              ...tls.witness.facts(),
              ...(sanitized ? { sanitized: true } : {}),
            },
            ...(unread ? { success: false } : {}),
          },
          attribution,
        ),
      );

      return response;
    } catch (rawErr) {
      // No injector-thrown message may carry the credential to the agent:
      // redirect targets and driver messages are attacker-influenced text, and
      // a thrown message reaches the model through the MCP tool result and the
      // REST error body without passing any result-shaped redaction.
      //
      // The connector has judged every handshake and told the witness: here the same alert can come
      // over an agreed exchange, so a raw error's shape tells no refusal.
      const err = passError(tls.witness.refusal() ?? rawErr, [textOf(secretValue)]);
      if (isRecordedRefusal(err)) {
        this.auditLogger?.log(
          withAttribution(
            {
              eventType: "secret.use",
              secretId,
              detail: {
                context: "http",
                method: request.method,
                url: request.url,
                error: err.code,
                injection_type: injection.type,
                response_mode: request.responseMode ?? "filtered",
                ...(request.caPem === undefined ? {} : { ca_pinned: true }),
                ...tls.witness.facts(),
              },
              success: false,
            },
            attribution,
          ),
        );

        // DNS resolution failures are operational errors — return as response, don't throw
        if (err.code === ErrorCode.DNS_RESOLUTION_FAILED) {
          return { type: "http", status: null, error: err.code };
        }

        throw err;
      }

      const errorCode = this.classifyFetchError(err);

      this.auditLogger?.log(
        withAttribution(
          {
            eventType: "secret.use",
            secretId,
            detail: {
              context: "http",
              method: request.method,
              url: request.url,
              error: errorCode,
              injection_type: injection.type,
              response_mode: request.responseMode ?? "filtered",
              ...(request.caPem === undefined ? {} : { ca_pinned: true }),
              ...tls.witness.facts(),
            },
            success: false,
          },
          attribution,
        ),
      );

      return {
        type: "http",
        status: null,
        error: errorCode,
      };
    }
  }

  private static readonly MAX_REDIRECTS = 5;

  private async fetchWithRedirects(
    url: string,
    method: HttpMethod,
    headers: Record<string, string>,
    body: string | undefined,
    timeoutMs: number,
    followRedirects: FollowRedirects,
    injection: InjectionConfig | undefined,
    responseMode: ResponseMode,
    responseHeaderAllowlist: string[],
    urlAllowlist: string[],
    pins: Map<string, string[]>,
    dispatcher: Agent,
    values: readonly string[],
    pqKeyExchange: boolean,
  ): Promise<{ response: HttpResult; originRedacted: boolean }> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    let currentUrl = url;
    let currentHeaders = { ...headers };
    let remainingRedirects = HttpInjector.MAX_REDIRECTS;
    let redirectWarning: { text: string; originRedacted: boolean } | undefined;

    try {
      while (true) {
        const response = await undiciFetch(currentUrl, {
          method,
          headers: currentHeaders,
          body: body ?? null,
          signal: controller.signal,
          redirect: "manual",
          dispatcher,
        });

        const location =
          response.status >= 300 && response.status < 400 ? response.headers.get("location") : null;

        // Awaited here: handed back as a bare promise, its body would be read
        // after the `finally` below has cleared the deadline.
        if (followRedirects === "none" || !location) {
          const result = await this.buildResponse(
            response,
            responseMode,
            responseHeaderAllowlist,
            controller.signal,
          );
          if (redirectWarning) result.redirect_warning = redirectWarning.text;
          return { response: result, originRedacted: redirectWarning?.originRedacted ?? false };
        }

        // This hop's body is never read — release the connection before following.
        await response.body?.cancel().catch(() => {});

        if (remainingRedirects <= 0) {
          throw new VaultError(ErrorCode.REDIRECT_POLICY_VIOLATION, vaultText`Too many redirects`);
        }
        remainingRedirects--;

        // Resolve redirect URL
        let redirectUrl: URL;
        try {
          redirectUrl = new URL(location, currentUrl);
        } catch {
          throw new VaultError(
            ErrorCode.REDIRECT_POLICY_VIOLATION,
            vaultText`Redirect target does not parse`,
          );
        }

        // Validate redirect target against SSRF (includes DNS rebinding check)
        try {
          const redirectValidated = await validateUrl(redirectUrl.toString());
          // Re-pin: this hop's hostname connects only to the addresses its own
          // pre-flight validation just approved.
          if (redirectValidated.resolvedAddresses) {
            pins.set(redirectUrl.hostname.toLowerCase(), redirectValidated.resolvedAddresses);
          }
        } catch {
          // Origin only, never the full URL: the hop is authored by the endpoint
          // that just received the credential, so its path and query are
          // attacker-controlled and can carry the value back.
          throw new VaultError(
            ErrorCode.REDIRECT_POLICY_VIOLATION,
            vaultText`Redirect target blocked: ${outside(redirectUrl.origin, values)}`,
          );
        }

        // §4.5.2: every hop is independently re-validated against the secret's
        // URL allowlist (deny-by-default) — a redirect can never carry the
        // request to a non-allowlisted target, whichever follow_redirects mode
        // is active. Checked before the hop executes.
        if (!matchesUrlAllowlist(redirectUrl.toString(), urlAllowlist)) {
          throw VaultError.urlNotAllowed(outside(redirectUrl.origin, values));
        }

        // Behind the two refusals above, so that a hop they refuse keeps its code.
        if (pqKeyExchange && redirectUrl.protocol !== "https:") {
          throw VaultError.pqKeyExchangeRequired("context");
        }

        const originalUrl = new URL(currentUrl);
        const isCrossOrigin =
          redirectUrl.protocol !== originalUrl.protocol ||
          redirectUrl.hostname !== originalUrl.hostname ||
          redirectUrl.port !== originalUrl.port;

        if (followRedirects === "same-origin" && isCrossOrigin) {
          // Strip all injected credentials on cross-origin redirect
          currentHeaders = { ...currentHeaders };
          delete currentHeaders["Authorization"];

          // Strip injected query param
          if (injection?.type === "query" && injection.query_param) {
            redirectUrl.searchParams.delete(injection.query_param);
          }

          // Strip injected custom header
          if (injection?.type === "header" && injection.header_name) {
            const headerToStrip = injection.header_name.toLowerCase();
            currentHeaders = Object.fromEntries(
              Object.entries(currentHeaders).filter(([k]) => k.toLowerCase() !== headerToStrip),
            );
          }

          const shown =
            responseMode === "full"
              ? { text: redirectUrl.origin, changed: false }
              : redactValuesTracked(redirectUrl.origin, values);
          redirectWarning = {
            text: `Cross-origin redirect to ${shown.text} — credentials stripped`,
            originRedacted: shown.changed,
          };
        }

        currentUrl = redirectUrl.toString();
      }
    } finally {
      clearTimeout(timeout);
    }
  }

  private async buildResponse(
    response: UndiciResponse,
    responseMode: ResponseMode,
    responseHeaderAllowlist: string[],
    deadline: AbortSignal,
  ): Promise<HttpResult> {
    if (responseMode === "status_only") {
      // Structural I2a (thesis §4.5.2): the body is never read — the echo
      // channel is absent, not filtered. Cancel releases the connection.
      await response.body?.cancel().catch(() => {});

      const allowed = new Set(responseHeaderAllowlist.map((name) => name.toLowerCase()));
      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        if (allowed.has(key.toLowerCase())) {
          responseHeaders[key] = value;
        }
      });

      const result: HttpResult = { type: "http", status: response.status };
      if (Object.keys(responseHeaders).length > 0) {
        result.headers = responseHeaders;
      }
      return result;
    }

    const responseHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      responseHeaders[key] = value;
    });
    const unread = (error: ErrorCode): HttpResult => ({
      type: "http",
      status: response.status,
      headers: responseHeaders,
      error,
    });

    // Bounded read: past `MAX_HTTP_RESPONSE_BYTES` the body is refused,
    // never truncated — a cut mid-string can split an echoed credential past
    // the redactor.
    if (contentLengthExceeds(response.headers, MAX_HTTP_RESPONSE_BYTES)) {
      await response.body?.cancel().catch(() => {});
      return unread(ErrorCode.RESPONSE_TOO_LARGE);
    }

    let read: CappedBodyRead;
    try {
      read = await readBodyCapped(
        response.body as ReadableStream<Uint8Array> | null,
        MAX_HTTP_RESPONSE_BYTES,
        { zeroChunks: true },
      );
    } catch (err) {
      return unread(this.bodyReadCode(err, deadline));
    }
    if (!read.ok) return unread(ErrorCode.RESPONSE_TOO_LARGE);

    let body: string;
    try {
      body = new TextDecoder().decode(read.bytes);
    } finally {
      wipeBuffer(read.bytes);
    }

    return {
      type: "http",
      status: response.status,
      headers: responseHeaders,
      body,
    };
  }

  /**
   * The code of a body read that failed after the head: `TIMEOUT` by the
   * deadline's own signal or undici's body timeout — the classifier's `abort`
   * also reads a peer's `ECONNABORTED` —, `TLS_ERROR` where the classifier
   * names one, any other the target's `RESPONSE_INCOMPLETE`.
   */
  private bodyReadCode(err: unknown, deadline: AbortSignal): ErrorCode {
    if (deadline.aborted || remoteCodeOf(err) === "UND_ERR_BODY_TIMEOUT") return ErrorCode.TIMEOUT;
    return this.classifyFetchError(err) === ErrorCode.TLS_ERROR
      ? ErrorCode.TLS_ERROR
      : ErrorCode.RESPONSE_INCOMPLETE;
  }

  private classifyFetchError(err: unknown): string {
    if (!(err instanceof Error)) return ErrorCode.INTERNAL_ERROR;

    // Node's fetch wraps the real error in `cause`
    const cause = (err as { cause?: Error }).cause;
    const message = err.message.toLowerCase();
    const causeMessage = cause?.message?.toLowerCase() ?? "";
    const causeCode = ((cause as { code?: string })?.code ?? "").toLowerCase();
    const combined = `${message} ${causeMessage} ${causeCode}`;

    if (err.name === "AbortError" || combined.includes("abort") || combined.includes("timeout")) {
      return ErrorCode.TIMEOUT;
    }
    if (
      combined.includes("enotfound") ||
      combined.includes("getaddrinfo") ||
      combined.includes("dns")
    ) {
      return ErrorCode.DNS_RESOLUTION_FAILED;
    }
    if (combined.includes("econnrefused") || combined.includes("connection refused")) {
      return ErrorCode.CONNECTION_REFUSED;
    }
    if (
      combined.includes("tls") ||
      combined.includes("ssl") ||
      combined.includes("certificate") ||
      combined.includes("cert_")
    ) {
      return ErrorCode.TLS_ERROR;
    }

    return ErrorCode.INTERNAL_ERROR;
  }
}
