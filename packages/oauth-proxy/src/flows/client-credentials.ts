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
import { getScopesSeparator } from "../providers.js";

export interface ClientCredentialsResult {
  access_token: string;
  expires_in?: number;
}

export class ClientCredentialsFlow {
  /**
   * Authenticate via client_credentials grant.
   * POST to token_endpoint with client_id + client_secret.
   * `beforeRequest` is called in the turn of that POST; what it throws leaves as
   * thrown, with nothing sent.
   */
  async authenticate(
    config: OAuthProviderConfig,
    beforeRequest?: () => void,
  ): Promise<ClientCredentialsResult> {
    if (!config.client_secret) {
      throw VaultError.oauthFlowFailed("client_secret is required for client_credentials flow");
    }

    const params = new URLSearchParams({
      grant_type: "client_credentials",
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    applyTokenEndpointAuth(config, params, headers);

    if (config.scopes && config.scopes.length > 0) {
      const separator = getScopesSeparator(config.provider);
      params.set("scope", config.scopes.join(separator));
    }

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

    return {
      access_token: accessToken,
      expires_in: answerSeconds(body.expires_in),
    };
  }
}
