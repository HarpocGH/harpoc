import { describe, expect, it } from "vitest";
import {
  ACME_ERROR_TYPES,
  ACME_ORDER_STATES,
  acmeOrderStatusWord,
  acmeProblemWord,
} from "./acme-words.js";

const MARKER = "zq-foreign-text-marker";
const PREFIXED_MARKER = `urn:ietf:params:acme:error:${MARKER}`;

describe("ACME_ERROR_TYPES", () => {
  it("is RFC 8555 § 6.7's twenty-four and the registry's seven an RFC defines, as whole urns", () => {
    expect(ACME_ERROR_TYPES).toEqual([
      "urn:ietf:params:acme:error:accountDoesNotExist",
      "urn:ietf:params:acme:error:alreadyRevoked",
      "urn:ietf:params:acme:error:badCSR",
      "urn:ietf:params:acme:error:badNonce",
      "urn:ietf:params:acme:error:badPublicKey",
      "urn:ietf:params:acme:error:badRevocationReason",
      "urn:ietf:params:acme:error:badSignatureAlgorithm",
      "urn:ietf:params:acme:error:caa",
      "urn:ietf:params:acme:error:compound",
      "urn:ietf:params:acme:error:connection",
      "urn:ietf:params:acme:error:dns",
      "urn:ietf:params:acme:error:externalAccountRequired",
      "urn:ietf:params:acme:error:incorrectResponse",
      "urn:ietf:params:acme:error:invalidContact",
      "urn:ietf:params:acme:error:malformed",
      "urn:ietf:params:acme:error:orderNotReady",
      "urn:ietf:params:acme:error:rateLimited",
      "urn:ietf:params:acme:error:rejectedIdentifier",
      "urn:ietf:params:acme:error:serverInternal",
      "urn:ietf:params:acme:error:tls",
      "urn:ietf:params:acme:error:unauthorized",
      "urn:ietf:params:acme:error:unsupportedContact",
      "urn:ietf:params:acme:error:unsupportedIdentifier",
      "urn:ietf:params:acme:error:userActionRequired",
      "urn:ietf:params:acme:error:autoRenewalCanceled",
      "urn:ietf:params:acme:error:autoRenewalExpired",
      "urn:ietf:params:acme:error:autoRenewalCancellationInvalid",
      "urn:ietf:params:acme:error:autoRenewalRevocationNotSupported",
      "urn:ietf:params:acme:error:unknownDelegation",
      "urn:ietf:params:acme:error:onionCAARequired",
      "urn:ietf:params:acme:error:alreadyReplaced",
    ]);
  });
});

describe("ACME_ORDER_STATES", () => {
  it("is the five order states of RFC 8555 § 7.1.3", () => {
    expect(ACME_ORDER_STATES).toEqual(["pending", "ready", "processing", "valid", "invalid"]);
  });
});

describe("acmeProblemWord", () => {
  it.each(ACME_ERROR_TYPES)("a listed type reads itself: %s", (type) => {
    expect(acmeProblemWord(type)).toBe(type);
  });

  it.each([
    { what: "the marker", value: MARKER },
    { what: "the marker under the ACME prefix", value: PREFIXED_MARKER },
    { what: "a listed name in upper case", value: "urn:ietf:params:acme:error:BADNONCE" },
    { what: "a listed name without its prefix", value: "badNonce" },
    {
      what: "the registry's draft type",
      value: "urn:ietf:params:acme:error:badAttestationStatement",
    },
    { what: "about:blank", value: "about:blank" },
    { what: "a number", value: 7 },
    { what: "nothing", value: undefined },
  ])("$what reads unknown problem", ({ value }) => {
    expect(acmeProblemWord(value)).toBe("unknown problem");
  });
});

describe("acmeOrderStatusWord", () => {
  it.each(ACME_ORDER_STATES)("a listed state reads itself: %s", (status) => {
    expect(acmeOrderStatusWord(status)).toBe(status);
  });

  it.each([
    { what: "the marker", value: MARKER },
    { what: "the marker under the ACME prefix", value: PREFIXED_MARKER },
    { what: "a listed state in upper case", value: "VALID" },
    { what: "an authorization's state", value: "deactivated" },
    { what: "a number", value: 7 },
    { what: "nothing", value: undefined },
  ])("$what reads unknown status", ({ value }) => {
    expect(acmeOrderStatusWord(value)).toBe("unknown status");
  });
});
