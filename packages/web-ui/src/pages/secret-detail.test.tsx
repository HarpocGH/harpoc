import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AccessPolicy } from "@harpoc/shared";
import type { ApiClient } from "../api/client";
import { makeAccessPolicy, makeSecret } from "../__fixtures__/builders";
import { SecretDetailPage } from "./secret-detail";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const secret = makeSecret;

const grant = (over: Partial<AccessPolicy> = {}): AccessPolicy =>
  makeAccessPolicy({
    id: "pol-1",
    secret_id: "sec-1",
    principal_id: "agent-7",
    permissions: ["read"],
    ...over,
  });

function api(over: Partial<ApiClient> = {}): ApiClient {
  return {
    getSecret: vi.fn().mockResolvedValue(secret()),
    getInjectionPolicy: vi.fn().mockResolvedValue({ response_mode: "filtered" }),
    getAccessPolicies: vi.fn().mockResolvedValue([]),
    getOAuthStatus: vi.fn().mockResolvedValue({ provider: "github" }),
    getCertificateStatus: vi.fn().mockResolvedValue({ issuer: "LE" }),
    refreshOAuth: vi.fn().mockResolvedValue({ refreshed: true, expires_at: null }),
    renewCertificate: vi.fn().mockResolvedValue({ issuer: "LE" }),
    ...over,
  } as ApiClient;
}

const matrixLink = (): string | undefined =>
  document.querySelector<HTMLAnchorElement>('a[href^="#/permissions"]')?.getAttribute("href") ??
  undefined;

describe("SecretDetailPage", () => {
  it("renders metadata and injection policy", async () => {
    render(<SecretDetailPage api={api()} handle="k1" />);
    await waitFor(() => expect(screen.getByText("k1")).toBeTruthy());
    expect(screen.getByText("response_mode")).toBeTruthy();
    expect(screen.getByText("filtered")).toBeTruthy();
  });

  it("renders the OAuth status panel for oauth_token secrets", async () => {
    const fake = api({
      getSecret: vi
        .fn()
        .mockResolvedValue(secret({ handle: "secret://o1", name: "o1", type: "oauth_token" })),
    });
    render(<SecretDetailPage api={fake} handle="o1" />);
    await waitFor(() => expect(screen.getByText("OAuth status")).toBeTruthy());
    expect(fake.getOAuthStatus).toHaveBeenCalledWith("o1");
    expect(screen.getByText("github")).toBeTruthy();
    expect(screen.getByText(/harpoc oauth connect/)).toBeTruthy();
  });

  it("renders the certificate status panel for certificate secrets", async () => {
    const fake = api({
      getSecret: vi
        .fn()
        .mockResolvedValue(secret({ handle: "secret://c1", name: "c1", type: "certificate" })),
    });
    render(<SecretDetailPage api={fake} handle="c1" />);
    await waitFor(() => expect(screen.getByText("Certificate status")).toBeTruthy());
    expect(fake.getCertificateStatus).toHaveBeenCalledWith("c1");
    expect(screen.getByText("LE")).toBeTruthy();
    expect(fake.getOAuthStatus).toHaveBeenCalledTimes(0);
  });

  it("the certificate status panel shows the key's algorithm and class", async () => {
    const fake = api({
      getSecret: vi
        .fn()
        .mockResolvedValue(secret({ handle: "secret://c1", name: "c1", type: "certificate" })),
      getCertificateStatus: vi
        .fn()
        .mockResolvedValue({ key_algorithm: "EC P-384", key_class: "classical" }),
    });
    render(<SecretDetailPage api={fake} handle="c1" />);
    await waitFor(() => expect(screen.getByText("Certificate status")).toBeTruthy());
    expect(screen.getByText("key_algorithm")).toBeTruthy();
    expect(screen.getByText("EC P-384")).toBeTruthy();
    expect(screen.getByText("key_class")).toBeTruthy();
    expect(screen.getByText("classical")).toBeTruthy();
  });

  it("fetches no OAuth/cert status for api_key secrets", async () => {
    const fake = api();
    render(<SecretDetailPage api={fake} handle="k1" />);
    await waitFor(() => expect(screen.getByText("k1")).toBeTruthy());
    expect(fake.getOAuthStatus).toHaveBeenCalledTimes(0);
    expect(fake.getCertificateStatus).toHaveBeenCalledTimes(0);
  });

  it("drops the OAuth panel when the page moves on to a non-OAuth secret", async () => {
    // The shell keeps one SecretDetailPage instance across a route change, so a
    // stale `type` must not outlive the handle it was loaded for: it would both
    // query the OAuth route for an api_key secret and leave the previous
    // secret's provider on screen under the new secret's name.
    const fake = api({
      getSecret: vi
        .fn()
        .mockResolvedValueOnce(secret({ handle: "secret://o1", name: "o1", type: "oauth_token" }))
        .mockResolvedValue(secret()),
    });
    const { rerender } = render(<SecretDetailPage api={fake} handle="o1" />);
    await waitFor(() => expect(screen.getByText("OAuth status")).toBeTruthy());

    rerender(<SecretDetailPage api={fake} handle="k1" />);
    await waitFor(() => expect(screen.getByText("k1")).toBeTruthy());
    expect(screen.queryByText("OAuth status")).toBeNull();
    expect(fake.getOAuthStatus).not.toHaveBeenCalledWith("k1");
  });

  it("points at the CLI when a secret carries no per-secret grants", async () => {
    render(<SecretDetailPage api={api()} handle="k1" />);
    await waitFor(() => expect(screen.getByText(/No per-secret grants/)).toBeTruthy());
    expect(screen.getByText(/harpoc policy grant/)).toBeTruthy();
  });

  it("offers the matrix as the other way to grant, prefiltered to this secret", async () => {
    render(
      <SecretDetailPage
        api={api({
          getSecret: vi
            .fn()
            .mockResolvedValue(secret({ handle: "secret://myproj/test-key", name: "test-key" })),
        })}
        handle="myproj/test-key"
      />,
    );
    await waitFor(() => expect(screen.getByText(/No per-secret grants/)).toBeTruthy());
    expect(matrixLink()).toBe("#/permissions?secret=myproj%2Ftest-key");
  });

  it("no longer defers editing to a future version", async () => {
    render(<SecretDetailPage api={api()} handle="k1" />);
    await waitFor(() => expect(screen.getByText(/No per-secret grants/)).toBeTruthy());
    expect(document.body.textContent).not.toContain("v1.4");
  });

  it("links each listed grant to the matrix", async () => {
    render(
      <SecretDetailPage
        api={api({ getAccessPolicies: vi.fn().mockResolvedValue([grant()]) })}
        handle="k1"
      />,
    );
    await waitFor(() => expect(screen.getByText(/agent-7/)).toBeTruthy());
    expect(matrixLink()).toBe("#/permissions?secret=k1");
  });

  it("lists per-secret grants when the secret has them", async () => {
    render(
      <SecretDetailPage
        api={api({
          getAccessPolicies: vi
            .fn()
            .mockResolvedValue([
              grant(),
              grant({ id: "pol-2", principal_id: "agent-8", permissions: ["read", "use"] }),
            ]),
        })}
        handle="k1"
      />,
    );
    await waitFor(() => expect(screen.getByText(/agent-7/)).toBeTruthy());
    expect(screen.getByText(/agent-8/)).toBeTruthy();
    expect(screen.queryByText(/No per-secret grants/)).toBeNull();
  });

  it("shows each grant as a row of its principal, its permissions and its expiry", async () => {
    render(
      <SecretDetailPage
        api={api({
          getAccessPolicies: vi
            .fn()
            .mockResolvedValue([
              grant({ permissions: ["read", "use"], expires_at: 1_700_000_000_000 }),
              grant({ id: "pol-2", principal_type: "tool", principal_id: "ci-runner" }),
            ]),
        })}
        handle="k1"
      />,
    );
    const table = (await screen.findByText(/agent-7/)).closest("table");
    const texts = (selector: string, of: Element | null | undefined): (string | null)[] =>
      [...(of?.querySelectorAll(selector) ?? [])].map((el) => el.textContent);
    expect(texts("thead th", table)).toEqual(["principal", "permissions", "expires", ""]);
    const rows = [...(table?.querySelectorAll("tbody tr") ?? [])];
    expect(rows.map((row) => texts("td", row))).toEqual([
      ["agent:agent-7", "readuse", "2023-11-14T22:13:20.000Z", "open in matrix"],
      ["tool:ci-runner", "read", "-", "open in matrix"],
    ]);
    expect(texts(".chip", rows[0])).toEqual(["read", "use"]);
  });

  it("shows the secret's own times as times", async () => {
    render(
      <SecretDetailPage
        api={api({
          getSecret: vi
            .fn()
            .mockResolvedValue(secret({ createdAt: 1_700_000_000_000, expiresAt: 4e12 })),
        })}
        handle="k1"
      />,
    );
    await waitFor(() => expect(screen.getByText("k1")).toBeTruthy());
    expect(screen.getByText("created_at").closest("tr")?.lastElementChild?.textContent).toBe(
      "2023-11-14T22:13:20.000Z",
    );
    expect(screen.getByText("expires_at").closest("tr")?.lastElementChild?.textContent).toBe(
      "2096-10-02T07:06:40.000Z",
    );
  });

  it("shows the error instead of the page when the secret cannot be loaded", async () => {
    render(
      <SecretDetailPage
        api={api({ getSecret: vi.fn().mockRejectedValue(new Error("boom")) })}
        handle="k1"
      />,
    );
    await waitFor(() => expect(screen.getByText("boom")).toBeTruthy());
    expect(screen.queryByText("Injection policy")).toBeNull();
  });

  it("mounts the actions slot", async () => {
    const { container } = render(<SecretDetailPage api={api()} handle="k1" />);
    await waitFor(() => expect(screen.getByText("k1")).toBeTruthy());
    expect(container.querySelector("section#actions")).toBeTruthy();
  });

  it("refreshes the OAuth token from the panel and reloads the status", async () => {
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })),
      refreshOAuth: vi.fn().mockResolvedValue({ refreshed: true, expires_at: 1_700_000_000_000 }),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    const button = await screen.findByRole("button", { name: /refresh token/i });
    fireEvent.click(button);
    await waitFor(() => expect(stub.refreshOAuth).toHaveBeenCalledWith("secret://k1"));
    await screen.findByText(/token refreshed/i);
    // Initial load plus the reload the successful refresh triggers: the panel
    // must show the new expiry, not the one the refresh just replaced.
    await waitFor(() => expect(stub.getOAuthStatus).toHaveBeenCalledTimes(2));
  });

  it("names the new expiry in the refresh notice", async () => {
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })),
      refreshOAuth: vi.fn().mockResolvedValue({ refreshed: true, expires_at: 1_700_000_000_000 }),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    fireEvent.click(await screen.findByRole("button", { name: /refresh token/i }));
    await screen.findByText(new RegExp(new Date(1_700_000_000_000).toISOString()));
  });

  it("names a new expiry that no Date holds by its number in the refresh notice", async () => {
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })),
      refreshOAuth: vi
        .fn()
        .mockResolvedValue({ refreshed: true, expires_at: 8_640_000_000_000_001 }),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    fireEvent.click(await screen.findByRole("button", { name: /refresh token/i }));
    await screen.findByText("Token refreshed — expires 8640000000000001");
  });

  it("surfaces a refusal from the refresh route inline", async () => {
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })),
      refreshOAuth: vi.fn().mockRejectedValue(new Error("No refresh token stored")),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    fireEvent.click(await screen.findByRole("button", { name: /refresh token/i }));
    await screen.findByText(/no refresh token stored/i);
    expect(stub.getOAuthStatus).toHaveBeenCalledTimes(1);
  });

  it("narrows the OAuth hint to re-authorization now that refresh has a button", async () => {
    const stub = api({ getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })) });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    await screen.findByText(/harpoc oauth connect/);
    expect(screen.queryByText(/harpoc oauth connect \/ refresh/)).toBeNull();
  });

  it("renew asks for confirmation and does nothing when declined", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "certificate" })),
      renewCertificate: vi.fn(),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    fireEvent.click(await screen.findByRole("button", { name: /renew certificate/i }));
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(stub.renewCertificate).toHaveBeenCalledTimes(0);
  });

  it("renew (confirmed) calls the route and reloads the certificate status", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "certificate" })),
      renewCertificate: vi.fn().mockResolvedValue({ issuer: "LE" }),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    fireEvent.click(await screen.findByRole("button", { name: /renew certificate/i }));
    await waitFor(() => expect(stub.renewCertificate).toHaveBeenCalledWith("secret://k1"));
    await screen.findByText(/certificate renewed/i);
    await waitFor(() => expect(stub.getCertificateStatus).toHaveBeenCalledTimes(2));
  });

  it("renew (confirmed) surfaces an ACCESS_DENIED failure inline", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "certificate" })),
      renewCertificate: vi.fn().mockRejectedValue(new Error("Access denied")),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    fireEvent.click(await screen.findByRole("button", { name: /renew certificate/i }));
    await screen.findByText(/access denied/i);
    expect(stub.getCertificateStatus).toHaveBeenCalledTimes(1);
  });

  it("keeps the --http-port pointer on the certificate panel", async () => {
    const stub = api({ getSecret: vi.fn().mockResolvedValue(secret({ type: "certificate" })) });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    await screen.findByText(/harpoc cert renew --http-port/);
  });

  it("offers neither lifecycle button on a plain api_key secret", async () => {
    render(<SecretDetailPage api={api()} handle="k1" />);
    await waitFor(() => expect(screen.getByText("k1")).toBeTruthy());
    expect(screen.queryByRole("button", { name: /refresh token/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /renew certificate/i })).toBeNull();
  });

  it("re-enables the refresh button after a refusal", async () => {
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })),
      refreshOAuth: vi.fn().mockRejectedValue(new Error("No refresh token stored")),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    const button = (await screen.findByRole("button", {
      name: /refresh token/i,
    })) as HTMLButtonElement;
    fireEvent.click(button);
    await screen.findByText(/no refresh token stored/i);
    expect(button.disabled).toBe(false);
  });

  it("disables the refresh button while the call is in flight", async () => {
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "oauth_token" })),
      refreshOAuth: vi.fn().mockReturnValue(new Promise(() => undefined)),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    const button = (await screen.findByRole("button", {
      name: /refresh token/i,
    })) as HTMLButtonElement;
    fireEvent.click(button);
    await waitFor(() => expect(button.disabled).toBe(true));
  });

  it("clears the previous notice when a renew confirmation is declined", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const stub = api({ getSecret: vi.fn().mockResolvedValue(secret({ type: "certificate" })) });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    const button = await screen.findByRole("button", { name: /renew certificate/i });
    fireEvent.click(button);
    await screen.findByText(/certificate renewed/i);
    confirmSpy.mockReturnValue(false);
    fireEvent.click(button);
    await waitFor(() => expect(screen.queryByText(/certificate renewed/i)).toBeNull());
  });

  it("clears the previous error when a renew confirmation is declined", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const stub = api({
      getSecret: vi.fn().mockResolvedValue(secret({ type: "certificate" })),
      renewCertificate: vi.fn().mockRejectedValue(new Error("Access denied")),
    });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    const button = await screen.findByRole("button", { name: /renew certificate/i });
    fireEvent.click(button);
    await screen.findByText(/access denied/i);
    confirmSpy.mockReturnValue(false);
    fireEvent.click(button);
    await waitFor(() => expect(screen.queryByText(/access denied/i)).toBeNull());
  });

  it.each([
    ["certificate", /renew certificate/i],
    ["oauth_token", /refresh token/i],
  ] as const)("the lifecycle button on a %s secret is type=button", async (type, name) => {
    const stub = api({ getSecret: vi.fn().mockResolvedValue(secret({ type })) });
    render(<SecretDetailPage api={stub} handle="secret://k1" />);
    const button = await screen.findByRole("button", { name });
    expect(button.getAttribute("type")).toBe("button");
  });
});
