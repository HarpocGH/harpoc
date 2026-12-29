import { describe, expect, it } from "vitest";
import { ErrorCode, OAuthGrantType } from "@harpoc/shared";
import type { StartOAuthFlowInput } from "@harpoc/shared";
import { formatIssues, providerConfigFromFlowInput } from "./flow-input.js";
import { expectVaultError } from "@harpoc/test-utils";

function baseInput(overrides: Partial<StartOAuthFlowInput> = {}): StartOAuthFlowInput {
  return {
    name: "gh-token",
    provider: "github",
    grant_type: OAuthGrantType.AUTHORIZATION_CODE,
    client_id: "client-1",
    ...overrides,
  };
}

describe("providerConfigFromFlowInput", () => {
  it("fills the endpoints from the github preset", () => {
    const { config } = providerConfigFromFlowInput(
      baseInput({ grant_type: OAuthGrantType.DEVICE_CODE }),
    );
    expect(config.token_endpoint).toBe("https://github.com/login/oauth/access_token");
    expect(config.auth_endpoint).toBe("https://github.com/login/oauth/authorize");
    expect(config.device_authorization_endpoint).toBe("https://github.com/login/device/code");
  });

  it("leaves scopes to the flow-time preset merge when the input omits them", () => {
    const { config } = providerConfigFromFlowInput(baseInput());
    expect(config.scopes).toBeUndefined();
  });

  it("passes input scopes through", () => {
    const { config } = providerConfigFromFlowInput(baseInput({ scopes: ["repo", "user:email"] }));
    expect(config.scopes).toEqual(["repo", "user:email"]);
  });

  it("passes client_secret through untouched", () => {
    const { config } = providerConfigFromFlowInput(baseInput({ client_secret: "s3cret" }));
    expect(config.client_secret).toBe("s3cret");
  });

  it("passes token_endpoint_auth_method through untouched", () => {
    const { config } = providerConfigFromFlowInput(
      baseInput({ token_endpoint_auth_method: "client_secret_basic" }),
    );
    expect(config.token_endpoint_auth_method).toBe("client_secret_basic");
  });

  it.each([true, false, undefined])("hands pq_key_exchange on: %s", (asked) => {
    const { config } = providerConfigFromFlowInput(baseInput({ pq_key_exchange: asked }));
    expect(config.pq_key_exchange).toBe(asked);
  });

  it("lets explicit endpoints win over the preset", () => {
    const { config } = providerConfigFromFlowInput(
      baseInput({
        grant_type: OAuthGrantType.DEVICE_CODE,
        auth_endpoint: "https://ghe.example.com/login/oauth/authorize",
        token_endpoint: "https://ghe.example.com/login/oauth/access_token",
        device_authorization_endpoint: "https://ghe.example.com/login/device/code",
      }),
    );
    expect(config.auth_endpoint).toBe("https://ghe.example.com/login/oauth/authorize");
    expect(config.token_endpoint).toBe("https://ghe.example.com/login/oauth/access_token");
    expect(config.device_authorization_endpoint).toBe("https://ghe.example.com/login/device/code");
  });

  it("rejects a custom provider without a token endpoint", async () => {
    const err = await expectVaultError(
      () =>
        providerConfigFromFlowInput(
          baseInput({ provider: "custom", grant_type: OAuthGrantType.CLIENT_CREDENTIALS }),
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toBe('token_endpoint is required for provider "custom"');
  });

  it("rejects an authorization_code custom config without an auth endpoint", async () => {
    const err = await expectVaultError(
      () =>
        providerConfigFromFlowInput(
          baseInput({
            provider: "custom",
            token_endpoint: "https://auth.example.com/token",
          }),
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toBe(
      "auth_endpoint: auth_endpoint is required for authorization_code grant type",
    );
  });

  it("puts extras.redirect_uri on the config", () => {
    const { config } = providerConfigFromFlowInput(baseInput(), {
      redirect_uri: "http://127.0.0.1:8123/callback",
    });
    expect(config.redirect_uri).toBe("http://127.0.0.1:8123/callback");
  });

  it("omits redirect_uri when no extras are given", () => {
    const { config } = providerConfigFromFlowInput(baseInput());
    expect(config.redirect_uri).toBeUndefined();
  });

  it("passes project through", () => {
    const { project } = providerConfigFromFlowInput(baseInput({ project: "my-project" }));
    expect(project).toBe("my-project");
  });

  it("leaves project undefined when the input has none", () => {
    const { project } = providerConfigFromFlowInput(baseInput());
    expect(project).toBeUndefined();
  });
});

describe("the refusal text", () => {
  it("renders as renderSchemaIssues does: a path-less issue as <root> (formatIssues), an enum's refusal as its option list (the mapper)", async () => {
    expect(
      formatIssues([
        { path: [], message: 'Unrecognized key: "bogus"' },
        { path: ["scopes", 0], message: "Too small" },
      ]),
    ).toBe('<root>: Unrecognized key: "bogus"; scopes.0: Too small');

    const err = await expectVaultError(
      () =>
        providerConfigFromFlowInput(
          baseInput({
            provider: "nope" as never,
            grant_type: OAuthGrantType.CLIENT_CREDENTIALS,
            token_endpoint: "https://auth.example.com/token",
          }),
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toBe("provider: must be one of github, google, microsoft, slack, custom");
  });
});
