import {
  answerObject,
  answerSeconds,
  pinnedPost,
  unreachedEndpoint,
  validateUrl,
} from "@harpoc/core";
import type { PinnedAnswer } from "@harpoc/core";
import { VaultError, applyTokenEndpointAuth, renderVaultText } from "@harpoc/shared";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { oauthErrorWord, shownUserCode, shownVerificationUri } from "../oauth-codes.js";
import { getScopesSeparator } from "../providers.js";

export interface DeviceCodeStartResult {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete?: string;
  expires_in: number;
  interval: number;
}

export interface DeviceCodeTokenResult {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
}

/**
 * The largest whole number of seconds whose milliseconds node's timer holds
 * (2^31 − 1 ms): a longer pause fires after 1 ms with a `TimeoutOverflowWarning`.
 */
const MAX_POLL_INTERVAL_SECONDS = 2_147_483;

/** The shortest `interval` `answerSeconds` takes from an answer (RFC 8628 § 3.2). */
const MIN_POLL_INTERVAL_SECONDS = 1;

/** A comparison, not `Math.max`: `NaN >= 1` is false, so `NaN` pauses one second. */
function pollPauseSeconds(interval: number): number {
  return interval >= MIN_POLL_INTERVAL_SECONDS
    ? Math.min(interval, MAX_POLL_INTERVAL_SECONDS)
    : MIN_POLL_INTERVAL_SECONDS;
}

export class DeviceCodeFlow {
  /**
   * Start the device code flow by requesting a device code from the provider.
   */
  async startFlow(config: OAuthProviderConfig): Promise<DeviceCodeStartResult> {
    if (!config.device_authorization_endpoint) {
      throw VaultError.oauthFlowFailed(
        "device_authorization_endpoint is required for device_code flow",
      );
    }

    const params = new URLSearchParams({
      client_id: config.client_id,
    });

    if (config.scopes && config.scopes.length > 0) {
      const separator = getScopesSeparator(config.provider);
      params.set("scope", config.scopes.join(separator));
    }

    const validated = await validateUrl(config.device_authorization_endpoint);

    let answer: PinnedAnswer;
    try {
      answer = await pinnedPost(
        validated,
        {
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Accept: "application/json",
          },
          body: params.toString(),
        },
        30_000,
        { pqKeyExchange: config.pq_key_exchange ?? false },
      );
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.oauthFlowFailed(
        renderVaultText(unreachedEndpoint("device authorization endpoint", err)),
      );
    }

    if (answer.status >= 300 && answer.status < 400) {
      throw VaultError.oauthFlowFailed(
        "the device authorization endpoint answered with a redirect",
      );
    }
    if (answer.status < 200 || answer.status > 299) {
      throw VaultError.oauthFlowFailed(
        `Device authorization endpoint returned HTTP ${answer.status}`,
      );
    }

    const body = answerObject(answer.text);
    if (body === undefined) {
      throw VaultError.oauthFlowFailed("Invalid JSON response from device authorization endpoint");
    }

    const deviceCode = body.device_code;

    if (!deviceCode || !body.user_code || !body.verification_uri) {
      throw VaultError.oauthFlowFailed(
        "Missing device_code, user_code, or verification_uri in response",
      );
    }

    const userCode = shownUserCode(body.user_code);
    const verificationUri = shownVerificationUri(body.verification_uri);
    if (typeof deviceCode !== "string" || userCode === undefined || verificationUri === undefined) {
      throw VaultError.oauthFlowFailed("the device authorization answer is not usable");
    }
    const verificationUriComplete = shownVerificationUri(body.verification_uri_complete);

    return {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verificationUri,
      ...(verificationUriComplete === undefined
        ? {}
        : { verification_uri_complete: verificationUriComplete }),
      expires_in: answerSeconds(body.expires_in) ?? 900,
      interval: answerSeconds(body.interval) ?? 5,
    };
  }

  /**
   * Poll the token endpoint until authorization is granted, denied, or expired.
   * Respects the polling interval and handles slow_down responses.
   * `beforeRequest` is called in the turn of each poll; what it throws ends the
   * polling as thrown, with nothing sent.
   */
  async pollForToken(
    deviceCode: string,
    interval: number,
    config: OAuthProviderConfig,
    expiresIn: number,
    signal?: AbortSignal,
    beforeRequest?: () => void,
  ): Promise<DeviceCodeTokenResult> {
    const validated = await validateUrl(config.token_endpoint);

    let currentInterval = interval;
    const deadline = Date.now() + expiresIn * 1000;

    while (Date.now() < deadline) {
      if (signal?.aborted) {
        throw VaultError.oauthFlowFailed("Polling aborted");
      }

      await this.sleep(pollPauseSeconds(currentInterval) * 1000, signal);

      if (signal?.aborted) {
        throw VaultError.oauthFlowFailed("Polling aborted");
      }

      const params = new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: deviceCode,
      });
      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      };
      applyTokenEndpointAuth(config, params, headers);
      beforeRequest?.();

      let answer: PinnedAnswer;
      try {
        answer = await pinnedPost(validated, { headers, body: params.toString() }, 30_000, {
          pqKeyExchange: config.pq_key_exchange ?? false,
        });
      } catch (err) {
        if (err instanceof VaultError) throw err;
        throw VaultError.oauthFlowFailed(renderVaultText(unreachedEndpoint("token endpoint", err)));
      }

      if (answer.status >= 300 && answer.status < 400) {
        throw VaultError.oauthFlowFailed("the token endpoint answered with a redirect");
      }

      const body = answerObject(answer.text);
      if (body === undefined) {
        throw VaultError.oauthFlowFailed("Invalid JSON response from token endpoint");
      }

      const accessToken = body.access_token;
      if (answer.status >= 200 && answer.status <= 299 && accessToken) {
        if (typeof accessToken !== "string") {
          throw VaultError.oauthFlowFailed("the token endpoint's answer holds no usable token");
        }
        const refreshToken = body.refresh_token || undefined;
        if (refreshToken !== undefined && typeof refreshToken !== "string") {
          throw VaultError.oauthFlowFailed("the token endpoint's answer holds no usable token");
        }
        return {
          access_token: accessToken,
          refresh_token: refreshToken,
          expires_in: answerSeconds(body.expires_in),
        };
      }

      const error = body.error;
      if (error === "authorization_pending") {
        continue;
      } else if (error === "slow_down") {
        currentInterval += 5;
        continue;
      } else if (error === "access_denied") {
        throw VaultError.oauthFlowFailed("User denied authorization");
      } else if (error === "expired_token") {
        throw VaultError.oauthCallbackTimeout();
      } else {
        throw VaultError.oauthFlowFailed(
          `Token endpoint error: ${error === undefined ? `HTTP ${answer.status}` : oauthErrorWord(error)}`,
        );
      }
    }

    throw VaultError.oauthCallbackTimeout();
  }

  /**
   * Abort-aware, unref'd sleep: a pending device flow must never block
   * process exit, and an abort ends the wait immediately (the caller's
   * post-sleep abort check turns it into the abort error).
   */
  private sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      if (signal?.aborted) {
        resolve();
        return;
      }
      const onAbort = (): void => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      timer.unref();
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }
}
