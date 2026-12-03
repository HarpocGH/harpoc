import { unreachedEndpoint, validateUrl } from "@harpoc/core";
import { VaultError, applyTokenEndpointAuth, renderVaultText } from "@harpoc/shared";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { jsonObject } from "../oauth-codes.js";
import { getScopesSeparator } from "../providers.js";

export interface ClientCredentialsResult {
  access_token: string;
  expires_in?: number;
}

export class ClientCredentialsFlow {
  /**
   * Authenticate via client_credentials grant.
   * POST to token_endpoint with client_id + client_secret.
   */
  async authenticate(config: OAuthProviderConfig): Promise<ClientCredentialsResult> {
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

    await validateUrl(config.token_endpoint);

    let response: Response;
    try {
      response = await fetch(config.token_endpoint, {
        method: "POST",
        headers,
        body: params.toString(),
        signal: AbortSignal.timeout(30_000),
        redirect: "manual",
      });
    } catch (err) {
      throw VaultError.oauthTokenExchangeFailed(
        renderVaultText(unreachedEndpoint("token endpoint", err)),
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      throw VaultError.oauthTokenExchangeFailed("the token endpoint answered with a redirect");
    }
    if (!response.ok) {
      throw VaultError.oauthTokenExchangeFailed(`Token endpoint returned HTTP ${response.status}`);
    }

    const body = await jsonObject(response);
    if (body === undefined) {
      throw VaultError.oauthTokenExchangeFailed("Invalid JSON response from token endpoint");
    }

    const accessToken = body.access_token as string | undefined;
    if (!accessToken) {
      throw VaultError.oauthTokenExchangeFailed("No access_token in response");
    }

    return {
      access_token: accessToken,
      expires_in: typeof body.expires_in === "number" ? body.expires_in : undefined,
    };
  }
}
