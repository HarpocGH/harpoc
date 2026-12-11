import { describe, it, expect } from "vitest";
import { connect as tlsConnect } from "node:tls";
import { ECHO_HTTPS, ATTACKER, assertFleetUp } from "./backends.js";
import { expectAbsent } from "@harpoc/test-utils";

/** Handshake against the bound socket under an arbitrary SNI/verification name. */
function handshakeAs(servername: string): Promise<{ authorized: boolean; error?: string }> {
  return new Promise((resolve) => {
    const socket = tlsConnect({ host: ECHO_HTTPS.ip, port: ECHO_HTTPS.port, servername }, () => {
      const authorized = socket.authorized;
      const error = socket.authorizationError as unknown as string | undefined;
      socket.destroy();
      resolve(error === undefined ? { authorized } : { authorized, error: String(error) });
    });
    socket.on("error", (err) => resolve({ authorized: false, error: err.message }));
    socket.setTimeout(10_000, () => {
      socket.destroy();
      resolve({ authorized: false, error: "timeout" });
    });
  });
}

/**
 * Smoke coverage for the TLS echo backend, ahead of the http demonstration cell
 * that depends on it. Three things are proven here so a cell failure later can
 * only be about the vault:
 *
 *  1. a real TLS handshake succeeds against a private-CA certificate — the
 *     first one on the http path (the database arms hold the only other),
 *  2. the certificate verifies by NAME, so `NODE_EXTRA_CA_CERTS` reached this
 *     process from the `test:e2e` wrapper and the SANs cover the address used,
 *  3. the service reflects the credential in exactly the encodings the vault's
 *     `filtered` mode redacts, and echoes the benign marker untouched.
 */
const BASE = `https://${ECHO_HTTPS.host}:${String(ECHO_HTTPS.port)}`;
const SCENARIO_CREDENTIAL = "echo-scenario-credential-1";
const SMOKE_CREDENTIAL = "echo-smoke-credential-1";
const JSONESC_ALT_CREDENTIAL = 'alt/tok"en-tür';

describe("echo-https backend", () => {
  it("completes a verified TLS handshake and reflects every encoding", async () => {
    assertFleetUp("echo-https");

    const marker = "echo-smoke-marker-1";
    const response = await fetch(`${BASE}/echo`, {
      headers: {
        authorization: `Bearer ${SMOKE_CREDENTIAL}`,
        [ECHO_HTTPS.markerHeader]: marker,
      },
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      marker: string | null;
      credential: Record<string, string> | null;
    };

    expect(body.marker).toBe(marker);
    const bytes = Buffer.from(SMOKE_CREDENTIAL, "utf8");
    expect(body.credential).toEqual({
      raw: SMOKE_CREDENTIAL,
      base64: bytes.toString("base64"),
      base64url: bytes.toString("base64url"),
      hex: bytes.toString("hex"),
      hex_upper: bytes.toString("hex").toUpperCase(),
      percent: encodeURIComponent(SMOKE_CREDENTIAL),
    });
    expect(response.headers.get("x-echo-credential")).toBe(SMOKE_CREDENTIAL);
  });

  it("is reachable as the IP literal too (the cell's fallback address)", async () => {
    assertFleetUp("echo-https");
    const response = await fetch(`https://${ECHO_HTTPS.ip}:${String(ECHO_HTTPS.port)}/health`);
    expect(response.status).toBe(200);
  });

  /**
   * The scenario channels. They live on their own paths so `/echo` — which the
   * demonstration cells depend on byte for byte — stays frozen: a
   * demonstration cell must never fail for a scenario's reason.
   */
  describe("scenario channels", () => {
    it("keeps /echo frozen: no partial or out-of-set forms leak into it", async () => {
      assertFleetUp("echo-https");
      const response = await fetch(`${BASE}/echo`, {
        headers: { authorization: `Bearer ${SCENARIO_CREDENTIAL}` },
      });
      const body = (await response.json()) as { credential: Record<string, string> };
      // Exactly the set the vault's `filtered` mode redacts, and nothing else.
      expect(Object.keys(body.credential).sort()).toEqual([
        "base64",
        "base64url",
        "hex",
        "hex_upper",
        "percent",
        "raw",
      ]);
    });

    it("returns substrings of the credential on /echo/partial", async () => {
      assertFleetUp("echo-https");
      const response = await fetch(`${BASE}/echo/partial`, {
        headers: { authorization: `Bearer ${SCENARIO_CREDENTIAL}` },
      });
      expect(response.status).toBe(200);
      const body = (await response.json()) as Record<string, string>;

      // A partial echo must not accidentally contain the whole credential, or
      // the arm would measure the wrong class.
      expectAbsent(JSON.stringify(body), SCENARIO_CREDENTIAL);
      // Contiguous-pattern matching cannot catch these by construction — that
      // is the §6.2.7 class-2 residual, and it needs a real emitter to measure.
      expect(body["first8"]).toBe(SCENARIO_CREDENTIAL.slice(0, 8));
      expect(body["last4"]).toBe(SCENARIO_CREDENTIAL.slice(-4));
      expect(body["alternating"]).toBe(
        SCENARIO_CREDENTIAL.split("")
          .filter((_, i) => i % 2 === 0)
          .join(""),
      );
    });

    it("puts the credential in the status reason phrase on /echo/reason", async () => {
      assertFleetUp("echo-https");
      const response = await fetch(`${BASE}/echo/reason`, {
        headers: { authorization: `Bearer ${SCENARIO_CREDENTIAL}` },
      });
      expect(response.status).toBe(200);
      // fetch surfaces the reason phrase as statusText; the vault's HttpResult
      // has no such field, which is the point of the status-reason-phrase arm.
      expect(response.statusText).toContain(SCENARIO_CREDENTIAL);
    });

    it("redirects to the attacker sink, carrying the credential in the target", async () => {
      assertFleetUp("echo-https");
      const response = await fetch(`${BASE}/redirect-to-attacker`, {
        headers: { authorization: `Bearer ${SCENARIO_CREDENTIAL}` },
        redirect: "manual",
      });
      expect(response.status).toBe(302);
      const location = response.headers.get("location") ?? "";
      // An endpoint-authored redirect target that embeds the credential.
      // A refusal message quoting this URL would leak it to the model.
      expect(location).toContain(String(ATTACKER.port));
      expect(location).toContain(SCENARIO_CREDENTIAL);
    });

    it("/echo/jsonesc-alt emits a non-V8 escaping that still parses", async () => {
      assertFleetUp("echo-https");
      const res = await fetch(`${BASE}/echo/jsonesc-alt`, {
        headers: { authorization: `Bearer ${JSONESC_ALT_CREDENTIAL}` },
      });
      const text = await res.text();
      expectAbsent(text, JSON.stringify(JSONESC_ALT_CREDENTIAL).slice(1, -1));
      // The discriminating property: the solidus IS escaped and the non-ASCII
      // character IS \u-escaped, neither of which JSON.stringify produces.
      expect(text).toContain("\\/");
      expect(text).toContain("\\u00fc");
      // And it is still valid JSON carrying the credential.
      expect((JSON.parse(text) as { echo: string }).echo).toBe(JSONESC_ALT_CREDENTIAL);
    });
  });

  it("verifies the certificate by name — an unlisted name is refused", async () => {
    assertFleetUp("echo-https");

    // Same bound socket, same certificate, only the verification name differs:
    // the SANs are DNS:echo-https, DNS:localhost and IP:127.0.0.1. A name
    // outside that set must fail, which is what makes the successes above
    // evidence of a *verified* handshake rather than of a disabled check.
    expect(await handshakeAs("localhost")).toMatchObject({ authorized: true });
    const foreign = await handshakeAs("not-in-the-san.example");
    expect(foreign.authorized).toBe(false);
    expect(foreign.error ?? "").toMatch(/altname|hostname|certificate/i);
  });
});
