import { describe, expect, it } from "vitest";

import { derChildren, requestPublicKeyInfo } from "./der-read.js";

/*
 * The request of RFC 7468 § 7, Figure 9 (EC P-224, 348 bytes): lengths in the short form and in
 * the long form of two octets. PUBLIC_KEY_INFO is what OpenSSL 3.5.3 reads of it with
 * `openssl req -noout -pubkey`.
 */
const REQUEST = bytes(`
MIIBWDCCAQcCAQAwTjELMAkGA1UEBhMCU0UxJzAlBgNVBAoTHlNpbW9uIEpvc2Vm
c3NvbiBEYXRha29uc3VsdCBBQjEWMBQGA1UEAxMNam9zZWZzc29uLm9yZzBOMBAG
ByqGSM49AgEGBSuBBAAhAzoABLLPSkuXY0l66MbxVJ3Mot5FCFuqQfn6dTs+9/CM
EOlSwVej77tj56kj9R/j9Q+LfysX8FO9I5p3oGIwYAYJKoZIhvcNAQkOMVMwUTAY
BgNVHREEETAPgg1qb3NlZnNzb24ub3JnMAwGA1UdEwEB/wQCMAAwDwYDVR0PAQH/
BAUDAwegADAWBgNVHSUBAf8EDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgM/ADA8
AhxBvfhxPFfbBbsE1NoFmCUczOFApEuQVUw3ZP69AhwWXk3dgSUsKnuwL5g/ftAY
dEQc8B8jAcnuOrfU`);
const PUBLIC_KEY_INFO = bytes(`
ME4wEAYHKoZIzj0CAQYFK4EEACEDOgAEss9KS5djSXroxvFUncyi3kUIW6pB+fp1
Oz738IwQ6VLBV6Pvu2PnqSP1H+P1D4t/KxfwU70jmnc=`);

function bytes(base64: string): Uint8Array {
  return new Uint8Array(Buffer.from(base64, "base64"));
}

function sequence(...children: Uint8Array[]): Uint8Array {
  const content = Buffer.concat(children);
  return Uint8Array.of(0x30, content.length, ...content);
}

const INTEGER = Uint8Array.of(0x02, 0x01, 0x00);
const BIT_STRING = Uint8Array.of(0x03, 0x01, 0x00);
const UTC_TIME = Uint8Array.of(0x17, 0x00);
const ATTRIBUTES = Uint8Array.of(0xa0, 0x00);
const EMPTY = sequence();
const KEY_INFO = sequence(EMPTY, BIT_STRING);

describe("derChildren", () => {
  it("answers each child's start, content and end, in order", () => {
    expect(derChildren(REQUEST, 0)).toEqual([
      { start: 4, contentStart: 8, end: 271 },
      { start: 271, contentStart: 273, end: 283 },
      { start: 283, contentStart: 285, end: 348 },
    ]);
    expect(derChildren(REQUEST, 4)?.map((child) => child.start)).toEqual([8, 11, 91, 171]);
    expect(derChildren(EMPTY, 0)).toEqual([]);
  });

  it.each([
    ["no byte", new Uint8Array(0)],
    ["a child cut behind its tag", Uint8Array.of(0x30, 0x01, 0x02)],
    ["a child that ends behind its parent", Uint8Array.of(0x30, 0x03, 0x02, 0x02, 0x00, 0x00)],
    ["an indefinite length", Uint8Array.of(0x30, 0x80, 0x00, 0x00)],
    ["a tag of more than one octet", Uint8Array.of(0x30, 0x03, 0x1f, 0x01, 0x00)],
    ["a length of more octets than are left", Uint8Array.of(0x30, 0x84, 0x00)],
  ])("%s answers undefined", (_label, der) => {
    expect(derChildren(der, 0)).toBeUndefined();
  });

  it.each([-5, 0.5, NaN, -Infinity])("a start that is no offset answers undefined: %s", (start) => {
    expect(derChildren(REQUEST, start)).toBeUndefined();
  });
});

describe("requestPublicKeyInfo", () => {
  it("answers the request's SubjectPublicKeyInfo, byte for byte", () => {
    expect(requestPublicKeyInfo(REQUEST)).toEqual(PUBLIC_KEY_INFO);
  });

  it("a request cut at any byte answers undefined and never throws", () => {
    expect(REQUEST.length).toBe(348);
    const answered = Array.from(REQUEST.keys()).filter(
      (length) => requestPublicKeyInfo(REQUEST.subarray(0, length)) !== undefined,
    );
    expect(answered).toEqual([]);
  });

  it("any byte value at any offset is read without a throw, each element inside the request", () => {
    const misread: string[] = [];
    let answers = 0;
    for (const offset of REQUEST.keys()) {
      const request = Uint8Array.from(REQUEST);
      for (let value = 0; value < 256; value += 1) {
        request[offset] = value;
        try {
          const parts = derChildren(request, 0) ?? [];
          const fields = parts[0] === undefined ? [] : (derChildren(request, parts[0].start) ?? []);
          const inside = [...parts, ...fields].every(
            ({ start, contentStart, end }) =>
              start >= 0 && start < contentStart && contentStart <= end && end <= request.length,
          );
          if (!inside) misread.push(`${offset}: ${value}`);
          if (requestPublicKeyInfo(request) !== undefined) answers += 1;
        } catch {
          misread.push(`${offset}: ${value} threw`);
        }
      }
    }
    expect(misread).toEqual([]);
    expect(answers).toBeGreaterThan(0);
  });

  it.each([0x31, 0x04])("a request under the tag %i in place of SEQUENCE is no request", (tag) => {
    const request = Uint8Array.from(REQUEST);
    request[0] = tag;
    expect(requestPublicKeyInfo(request)).toBeUndefined();
  });

  it("a request without its attributes is read, since OpenSSL takes one", () => {
    const info = sequence(INTEGER, EMPTY, KEY_INFO);
    expect(requestPublicKeyInfo(sequence(info, EMPTY, BIT_STRING))).toEqual(KEY_INFO);
  });

  it.each([
    ["with bytes behind it", Uint8Array.of(...REQUEST, 0, 0)],
    [
      "whose length has more octets than it needs",
      Uint8Array.of(0x30, 0x84, 0x00, 0x00, 0x01, 0x58, ...REQUEST.subarray(4)),
    ],
  ])("a request %s is read, since OpenSSL takes one", (_label, request) => {
    expect(requestPublicKeyInfo(request)).toEqual(PUBLIC_KEY_INFO);
  });

  it.each([
    [
      "a certificate of version 1",
      sequence(sequence(INTEGER, EMPTY, EMPTY, EMPTY, EMPTY, KEY_INFO), EMPTY, BIT_STRING),
    ],
    ["a revocation list", sequence(sequence(INTEGER, EMPTY, EMPTY, UTC_TIME), EMPTY, BIT_STRING)],
    ["a request without its signature", sequence(sequence(INTEGER, EMPTY, KEY_INFO, ATTRIBUTES))],
  ])("%s is no request", (_label, der) => {
    expect(requestPublicKeyInfo(der)).toBeUndefined();
  });
});
