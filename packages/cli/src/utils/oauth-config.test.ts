import { describe, expect, it } from "vitest";
import { ErrorCode, OAuthGrantType, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { buildOAuthProviderConfig, validateOAuthConnectFlags } from "./oauth-config.js";
import type { OAuthConnectFlags } from "./oauth-config.js";

describe("buildOAuthProviderConfig", () => {
  it("merges github preset token and auth endpoints", () => {
    const { config } = buildOAuthProviderConfig(
      "gh-token",
      OAuthGrantType.AUTHORIZATION_CODE,
      { provider: "github", clientId: "client-1" },
      undefined,
    );
    expect(config.token_endpoint).toBe("https://github.com/login/oauth/access_token");
    expect(config.auth_endpoint).toBe("https://github.com/login/oauth/authorize");
    expect(config.client_id).toBe("client-1");
  });

  it("leaves scopes to the flow-time preset merge when --scopes is omitted", () => {
    const { config } = buildOAuthProviderConfig(
      "gh-token",
      OAuthGrantType.AUTHORIZATION_CODE,
      { provider: "github", clientId: "client-1" },
      undefined,
    );
    expect(config.scopes).toBeUndefined();
  });

  it("splits --scopes on commas and trims entries", () => {
    const { config } = buildOAuthProviderConfig(
      "gh-token",
      OAuthGrantType.AUTHORIZATION_CODE,
      { provider: "github", clientId: "client-1", scopes: "repo, read:org ,user" },
      undefined,
    );
    expect(config.scopes).toEqual(["repo", "read:org", "user"]);
  });

  it("resolves the google device endpoint from the preset", () => {
    const { config } = buildOAuthProviderConfig(
      "g-token",
      OAuthGrantType.DEVICE_CODE,
      { provider: "google", clientId: "client-1" },
      undefined,
    );
    expect(config.device_authorization_endpoint).toBe("https://oauth2.googleapis.com/device/code");
  });

  it("rejects --device with the slack preset (no device endpoint)", () => {
    expect(() =>
      buildOAuthProviderConfig(
        "slack-token",
        OAuthGrantType.DEVICE_CODE,
        { provider: "slack", clientId: "client-1" },
        undefined,
      ),
    ).toThrow(/device_authorization_endpoint is required/);
  });

  it("requires --token-endpoint for a custom provider", () => {
    expect(() =>
      buildOAuthProviderConfig(
        "custom-token",
        OAuthGrantType.CLIENT_CREDENTIALS,
        { provider: "custom", clientId: "client-1" },
        "secret",
      ),
    ).toThrow(/token_endpoint is required for provider "custom"/);
  });

  it("surfaces the shared mapper's schema-validation error code", async () => {
    await expectVaultError(
      () =>
        buildOAuthProviderConfig(
          "custom-token",
          OAuthGrantType.CLIENT_CREDENTIALS,
          { provider: "custom", clientId: "client-1" },
          "secret",
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
  });

  it("requires an auth endpoint for authorization_code with a custom provider", () => {
    expect(() =>
      buildOAuthProviderConfig(
        "custom-token",
        OAuthGrantType.AUTHORIZATION_CODE,
        {
          provider: "custom",
          clientId: "client-1",
          tokenEndpoint: "https://auth.example.com/token",
        },
        undefined,
      ),
    ).toThrow(/auth_endpoint is required/);
  });

  it("accepts loopback HTTP endpoints", () => {
    const { config } = buildOAuthProviderConfig(
      "loop-token",
      OAuthGrantType.CLIENT_CREDENTIALS,
      {
        provider: "custom",
        clientId: "client-1",
        tokenEndpoint: "http://127.0.0.1:8080/token",
      },
      "secret",
    );
    expect(config.token_endpoint).toBe("http://127.0.0.1:8080/token");
  });

  it("rejects non-loopback HTTP endpoints (negative control)", () => {
    expect(() =>
      buildOAuthProviderConfig(
        "bad-token",
        OAuthGrantType.CLIENT_CREDENTIALS,
        {
          provider: "custom",
          clientId: "client-1",
          tokenEndpoint: "http://192.168.1.10:8080/token",
        },
        "secret",
      ),
    ).toThrow(/HTTPS/);
  });

  it("rejects an invalid --auth-method", () => {
    expect(() =>
      buildOAuthProviderConfig(
        "gh-token",
        OAuthGrantType.AUTHORIZATION_CODE,
        { provider: "github", clientId: "client-1", authMethod: "basic" },
        undefined,
      ),
    ).toThrow(/token_endpoint_auth_method/);
  });

  it("passes a valid --auth-method through", () => {
    const { config } = buildOAuthProviderConfig(
      "gh-token",
      OAuthGrantType.AUTHORIZATION_CODE,
      { provider: "github", clientId: "client-1", authMethod: "client_secret_basic" },
      "secret",
    );
    expect(config.token_endpoint_auth_method).toBe("client_secret_basic");
  });

  it("rejects an unknown provider", async () => {
    const err = await expectVaultError(
      () =>
        buildOAuthProviderConfig(
          "x-token",
          OAuthGrantType.AUTHORIZATION_CODE,
          { provider: "gitlab", clientId: "client-1" },
          undefined,
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toMatch(/^provider: /);
  });

  it("requires --provider and --client-id, refusing both as INVALID_INPUT VaultErrors", async () => {
    const missingProvider = await expectVaultError(
      () => buildOAuthProviderConfig("x", OAuthGrantType.AUTHORIZATION_CODE, {}, undefined),
      ErrorCode.INVALID_INPUT,
    );
    expect(missingProvider.message).toMatch(/--provider is required/);

    const missingClientId = await expectVaultError(
      () =>
        buildOAuthProviderConfig(
          "x",
          OAuthGrantType.AUTHORIZATION_CODE,
          { provider: "github" },
          undefined,
        ),
      ErrorCode.INVALID_INPUT,
    );
    expect(missingClientId.message).toMatch(/--client-id is required/);
  });

  it("throws the input-schema refusal as a SCHEMA_VALIDATION_ERROR VaultError", async () => {
    await expectVaultError(
      () =>
        buildOAuthProviderConfig(
          "has space",
          OAuthGrantType.AUTHORIZATION_CODE,
          { provider: "github", clientId: "client-1" },
          undefined,
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
  });

  // getting-started documents `--redirect-uri`.
  it("passes --redirect-uri into the config as redirect_uri", () => {
    const { config } = buildOAuthProviderConfig(
      "gh-token",
      OAuthGrantType.AUTHORIZATION_CODE,
      { provider: "github", clientId: "client-1", redirectUri: "http://127.0.0.1:8765/callback" },
      undefined,
    );
    expect(config.redirect_uri).toBe("http://127.0.0.1:8765/callback");
  });

  it("passes project through and includes the client secret in the config", () => {
    const { config, project } = buildOAuthProviderConfig(
      "proj-token",
      OAuthGrantType.CLIENT_CREDENTIALS,
      { provider: "github", clientId: "client-1", project: "my-project" },
      "s3cret",
    );
    expect(project).toBe("my-project");
    expect(config.client_secret).toBe("s3cret");
  });

  it("rejects an invalid secret name", async () => {
    const err = await expectVaultError(
      () =>
        buildOAuthProviderConfig(
          "has space",
          OAuthGrantType.AUTHORIZATION_CODE,
          { provider: "github", clientId: "client-1" },
          undefined,
        ),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toMatch(/^name: /);
  });
});

describe("validateOAuthConnectFlags", () => {
  it.each<{ flag: string; flags: OAuthConnectFlags; message: string }>([
    {
      flag: "--provider",
      flags: { clientId: "client-1" },
      message: "--provider is required (github | google | microsoft | slack | custom).",
    },
    { flag: "--client-id", flags: { provider: "github" }, message: "--client-id is required." },
  ])("refuses a missing $flag INVALID_INPUT", async ({ flags, message }) => {
    const err = await expectVaultError(
      () => validateOAuthConnectFlags("gh-token", OAuthGrantType.AUTHORIZATION_CODE, flags),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(message);
  });

  it("refuses what the build's schema parse refuses, SCHEMA_VALIDATION_ERROR", async () => {
    const err = await expectVaultError(
      () =>
        validateOAuthConnectFlags("custom-token", OAuthGrantType.CLIENT_CREDENTIALS, {
          provider: "custom",
          clientId: "client-1",
          tokenEndpoint: "http://192.0.2.10/token",
        }),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toBe(
      "token_endpoint: URL must use HTTPS (plain HTTP is allowed for loopback only)",
    );
  });

  it("refuses an unknown --provider SCHEMA_VALIDATION_ERROR naming the presets, never zod's sentence", async () => {
    const err = await expectVaultError(
      () =>
        validateOAuthConnectFlags("gh-token", OAuthGrantType.AUTHORIZATION_CODE, {
          provider: "nope",
          clientId: "client-1",
        }),
      ErrorCode.SCHEMA_VALIDATION_ERROR,
    );
    expect(err.message).toBe("provider: must be one of github, google, microsoft, slack, custom");
  });

  it.each<{ row: string; grant: OAuthGrantType; flags: OAuthConnectFlags }>([
    {
      row: "github authorization_code",
      grant: OAuthGrantType.AUTHORIZATION_CODE,
      flags: { provider: "github", clientId: "c" },
    },
    {
      row: "github authorization_code with client_secret_basic",
      grant: OAuthGrantType.AUTHORIZATION_CODE,
      flags: { provider: "github", clientId: "c", authMethod: "client_secret_basic" },
    },
    {
      row: "custom client_credentials with a token endpoint",
      grant: OAuthGrantType.CLIENT_CREDENTIALS,
      flags: { provider: "custom", clientId: "c", tokenEndpoint: "https://192.0.2.10/token" },
    },
    {
      row: "google device_code",
      grant: OAuthGrantType.DEVICE_CODE,
      flags: { provider: "google", clientId: "c" },
    },
    {
      row: "slack device_code, refused",
      grant: OAuthGrantType.DEVICE_CODE,
      flags: { provider: "slack", clientId: "c" },
    },
    {
      row: "custom client_credentials without a token endpoint, refused",
      grant: OAuthGrantType.CLIENT_CREDENTIALS,
      flags: { provider: "custom", clientId: "c" },
    },
  ])("agrees with the build with and without a client secret: $row", ({ grant, flags }) => {
    const outcome = (fn: () => unknown): string => {
      try {
        fn();
        return "accepted";
      } catch (err) {
        return err instanceof VaultError ? `${err.code}: ${err.message}` : String(err);
      }
    };
    const validated = outcome(() => validateOAuthConnectFlags("t", grant, flags));
    expect(outcome(() => buildOAuthProviderConfig("t", grant, flags, undefined))).toBe(validated);
    expect(outcome(() => buildOAuthProviderConfig("t", grant, flags, "S3CRET-TOKEN-xyz"))).toBe(
      validated,
    );
  });
});
