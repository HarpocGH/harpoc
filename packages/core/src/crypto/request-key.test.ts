import { createPrivateKey, createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { atInfinity, expectVaultError, overPublicKey } from "@harpoc/test-utils";

import { assertRequestOfKey, requestPublicKey } from "./request-key.js";

/*
 * The requests were made once with OpenSSL 3.5.3 for keys of __fixtures__/certs:
 *
 * openssl req -new -key rsa-key.pem -out rsa-request.pem -subj "/CN=fixture.example.com" \
 *   -addext "subjectAltName=DNS:fixture.example.com,DNS:alt.example.com"
 * openssl req -new -key ec-key.pem -out ec-request.pem -subj "/CN=ec.example.com"
 * openssl genpkey -algorithm ML-DSA-65 -out ml-dsa-65-key-both.pem
 * openssl req -new -key ml-dsa-65-key-both.pem -out ml-dsa-65-request.pem \
 *   -subj "/CN=pq.example.com"
 *
 * p384-request.pem and other-key.pem: vault-engine-certs.test.ts.
 *
 * ml-dsa-65-key-both.pem holds the seed and the expanded key, OpenSSL's default form.
 */
const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "certs");
const fx = (name: string): string => readFileSync(join(FIXTURES, name), "utf8");
const spki = (key: KeyObject | undefined): string | undefined =>
  key?.export({ type: "spki", format: "der" }).toString("base64");

const REQUEST = fx("ec-request.pem");
const relabelled = (pem: string, from: string, to: string): string => pem.replaceAll(from, to);

/** DER of a request's shape, its key an empty sequence. */
const NO_KEY = "MBAwCQIBADAAMACgADAAAwEA";

describe("requestPublicKey", () => {
  it.each([
    ["rsa-request.pem", "rsa-key.pem", "rsa"],
    ["ec-request.pem", "ec-key.pem", "ec"],
    ["ml-dsa-65-request.pem", "ml-dsa-65-key-both.pem", "ml-dsa-65"],
  ])("a request of each key type gives its key: %s", (request, key, type) => {
    const publicKey = requestPublicKey(fx(request));
    expect(publicKey?.asymmetricKeyType).toBe(type);
    expect(spki(publicKey)).toBe(spki(createPublicKey(fx(key))));
  });

  it.each([
    ["text around the request", `Subject: CN = ec.example.com\n${REQUEST}\nend\n`],
    ["lines that end in CR LF", relabelled(REQUEST, "\n", "\r\n")],
    [
      "the label NEW CERTIFICATE REQUEST",
      relabelled(REQUEST, "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"),
    ],
  ])("reads a request with %s", (_label, text) => {
    expect(spki(requestPublicKey(text))).toBe(spki(createPublicKey(fx("ec-key.pem"))));
  });

  it.each([
    ["an empty text", ""],
    ["a text without a PEM block", "not a request"],
    ["a certificate", fx("ec-cert.pem")],
    ["a private key", fx("ec-key.pem")],
    [
      "a certificate under a request's label",
      relabelled(fx("ec-cert.pem"), "CERTIFICATE", "CERTIFICATE REQUEST"),
    ],
    ["a request cut in its middle", REQUEST.replace(/\n[^\n]+\n-----END/, "\n-----END")],
    ["a request without its end line", REQUEST.slice(0, REQUEST.indexOf("-----END"))],
    [
      "a request whose key is none",
      `-----BEGIN CERTIFICATE REQUEST-----\n${NO_KEY}\n-----END CERTIFICATE REQUEST-----\n`,
    ],
  ])("a text that is no request gives undefined: %s", (_label, text) => {
    expect(requestPublicKey(text)).toBeUndefined();
  });
});

describe("assertRequestOfKey", () => {
  it.each([
    ["rsa-request.pem", "rsa-key.pem"],
    ["ec-request.pem", "ec-key.pem"],
    ["p384-request.pem", "p384-key.pem"],
    ["ml-dsa-65-request.pem", "ml-dsa-65-key-seed.pem"],
  ])("takes the request of the key: %s of %s", (request, key) => {
    expect(() => assertRequestOfKey(fx(request), createPrivateKey(fx(key)))).not.toThrow();
  });

  it.each([
    ["another key of its type", "rsa-request.pem", "other-key.pem"],
    ["a key on another curve", "ec-request.pem", "p384-key.pem"],
    ["a key of another type", "ml-dsa-65-request.pem", "ec-key.pem"],
  ])("refuses the request of %s", async (_label, request, key) => {
    const err = await expectVaultError(
      () => assertRequestOfKey(fx(request), createPrivateKey(fx(key))),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
    expect(err.message).toBe("Private key does not match certificate request");
  });

  it("refuses a request whose key names the point at infinity as one that does not parse", async () => {
    const own = createPublicKey(fx("p384-key.pem")).export({ type: "spki", format: "der" });
    const request = overPublicKey(fx("p384-request.pem"), atInfinity(own));
    expect(requestPublicKey(request)).toBeUndefined();

    const err = await expectVaultError(
      () => assertRequestOfKey(request, createPrivateKey(fx("p384-key.pem"))),
      ErrorCode.CERT_INVALID,
    );
    expect(err.message).toBe("Certificate invalid: certificate request PEM is not parseable");
  });

  it("refuses a text that is no request", async () => {
    const err = await expectVaultError(
      () => assertRequestOfKey("not a request", createPrivateKey(fx("ec-key.pem"))),
      ErrorCode.CERT_INVALID,
    );
    expect(err.message).toBe("Certificate invalid: certificate request PEM is not parseable");
  });

  it.each([
    ["ec-request.pem", "rsa-key.pem"],
    ["rsa-request.pem", "ec-key.pem"],
    ["ml-dsa-65-request.pem", "p384-key.pem"],
  ])(
    "a comparison across two key types leaves the next parse of a good key alone: %s with %s",
    (request, key) => {
      const requestPem = fx(request);
      const privateKey = createPrivateKey(fx(key));
      const goodKey = fx("other-key.pem");
      let refused: unknown;
      let parsed: KeyObject | undefined;
      let failed: unknown;

      // Nothing may stand between the comparison and the parse: a call that draws random bytes
      // empties OpenSSL's error queue, and the row could not go red.
      try {
        assertRequestOfKey(requestPem, privateKey);
      } catch (err) {
        refused = err;
      }
      try {
        parsed = createPrivateKey(goodKey);
      } catch (err) {
        failed = err;
      }

      expect((failed as NodeJS.ErrnoException | undefined)?.code).toBeUndefined();
      expect(parsed?.asymmetricKeyType).toBe("rsa");
      expect(refused).toMatchObject({ code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH });
    },
  );
});
