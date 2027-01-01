import { randomBytes } from "node:crypto";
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
import { generateCodeChallenge, generateCodeVerifier } from "../pkce.js";
import { getScopesSeparator } from "../providers.js";

export interface AuthCodeFlowStartResult {
  auth_url: string;
  state: string;
  code_verifier: string;
}

export interface TokenExchangeResult {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
}

/**
 * The one authorization-URL construction — startFlow and the manager's deferred
 * rebuild (which must wait for the actually-bound callback port) share it so the
 * parameter sets cannot drift.
 */
export function buildAuthorizationUrl(
  config: OAuthProviderConfig,
  redirectUri: string,
  state: string,
  codeChallenge: string,
): string {
  if (!config.auth_endpoint) {
    throw VaultError.oauthFlowFailed("auth_endpoint is required for authorization_code flow");
  }

  const url = new URL(config.auth_endpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", config.client_id);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");

  if (config.scopes && config.scopes.length > 0) {
    const separator = getScopesSeparator(config.provider);
    url.searchParams.set("scope", config.scopes.join(separator));
  }

  return url.toString();
}

export class AuthorizationCodeFlow {
  /**
   * Build the authorization URL with PKCE and state parameters.
   * Returns the URL to open in a browser, plus the state and verifier to keep in memory.
   */
  startFlow(config: OAuthProviderConfig, redirectUri: string): AuthCodeFlowStartResult {
    const state = randomBytes(32).toString("hex");
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = generateCodeChallenge(codeVerifier);

    return {
      auth_url: buildAuthorizationUrl(config, redirectUri, state, codeChallenge),
      state,
      code_verifier: codeVerifier,
    };
  }

  /**
   * Exchange the authorization code for tokens via POST to the token endpoint.
   * `beforeRequest` is called in the turn of that POST; what it throws leaves as
   * thrown, with nothing sent.
   */
  async handleCallback(
    code: string,
    config: OAuthProviderConfig,
    redirectUri: string,
    codeVerifier: string,
    beforeRequest?: () => void,
  ): Promise<TokenExchangeResult> {
    const params = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    applyTokenEndpointAuth(config, params, headers);

    const validated = await validateUrl(config.token_endpoint);
    beforeRequest?.();

    let answer: PinnedAnswer;
    try {
      answer = await pinnedPost(validated, { headers, body: params.toString() }, 30_000, {
        pqKeyExchange: config.pq_key_exchange ?? false,
      });
    } catch (err) {
      if (err instanceof VaultError) throw err;
      throw VaultError.oauthTokenExchangeFailed(
        renderVaultText(unreachedEndpoint("token endpoint", err)),
      );
    }

    if (answer.status >= 300 && answer.status < 400) {
      throw VaultError.oauthTokenExchangeFailed("the token endpoint answered with a redirect");
    }
    if (answer.status < 200 || answer.status > 299) {
      throw VaultError.oauthTokenExchangeFailed(`Token endpoint returned HTTP ${answer.status}`);
    }

    const body = answerObject(answer.text);
    if (body === undefined) {
      throw VaultError.oauthTokenExchangeFailed("Invalid JSON response from token endpoint");
    }

    const accessToken = body.access_token;
    if (!accessToken) {
      throw VaultError.oauthTokenExchangeFailed("No access_token in response");
    }
    if (typeof accessToken !== "string") {
      throw VaultError.oauthTokenExchangeFailed(
        "the token endpoint's answer holds no usable token",
      );
    }
    const refreshToken = body.refresh_token || undefined;
    if (refreshToken !== undefined && typeof refreshToken !== "string") {
      throw VaultError.oauthTokenExchangeFailed(
        "the token endpoint's answer holds no usable token",
      );
    }

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      expires_in: answerSeconds(body.expires_in),
    };
  }
}
