import { describe, expect, it } from "vitest";
import { parseRestBaseUrl } from "./rest-base-url.js";

const URL_PASSWORD = "s3cret";

describe("parseRestBaseUrl", () => {
  it.each([
    ["http://127.0.0.1:3000", "http://127.0.0.1:3000/"],
    ["http://localhost:3000/", "http://localhost:3000/"],
    ["http://[::1]:3000", "http://[::1]:3000/"],
    ["https://vault.example", "https://vault.example/"],
    ["https://vault.example/harpoc/", "https://vault.example/harpoc/"],
  ])("accepts %s with the base URL %s (origin and path, nothing else)", (value, baseUrl) => {
    const parsed = parseRestBaseUrl(value);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.baseUrl).toBe(baseUrl);
      expect(parsed.url.href).toBe(baseUrl);
    }
  });

  it.each([
    ["-", "flag"],
    ["--token-file", "flag"],
    ["", "not_a_url"],
    ["127.0.0.1:3000", "not_a_url"],
    ["vault", "not_a_url"],
    ["http://", "not_a_url"],
    ["ftp://vault.example", "scheme"],
    ["ws://vault.example", "scheme"],
    ["file:///run/harpoc", "scheme"],
    ["localhost:3000", "scheme"],
    ["https://user:s3cret@vault.example", "credentials"],
    ["https://user@vault.example", "credentials"],
    ["http://user:s3cret@vault.example", "credentials"],
    ["https://vault.example/?token=s3cret", "query_or_fragment"],
    ["https://vault.example/#s3cret", "query_or_fragment"],
    ["http://127.0.0.1:3000/?a=1", "query_or_fragment"],
    ["http://vault.example", "plain_http_off_loopback"],
    ["http://10.0.0.5:3000", "plain_http_off_loopback"],
    ["http://0.0.0.0:3000", "plain_http_off_loopback"],
  ])("refuses row %# as $1", (value, reason) => {
    expect(parseRestBaseUrl(value)).toEqual({ ok: false, reason });
  });

  it.each([
    ["blanks alone", "  "],
    ["a blank ahead", " https://vault.example"],
    ["a blank behind", "https://vault.example "],
    ["a line feed behind", "https://vault.example\n"],
    ["a tab the parser would drop", "https://vault\t.example"],
    ["a blank in the path", "https://vault.example/ --pq-key-exchange"],
    ["a no-break space", "https://vault.example/\u00a0x"],
    ["a line separator", "https://vault.example/\u2028x"],
    ["a byte-order mark ahead", "\ufeffhttps://vault.example"],
    ["a NUL", "https://vault.example/\0"],
    ["an escape character", "https://vault.example/\u001b"],
    ["a DEL", "https://vault.example/\u007f"],
    ["a C1 control character", "https://vault.example/\u0085"],
    ["a blank ahead of a flag", " --token-file"],
    ["a blank beside credentials", "https://user:s3cret@vault.example/ x"],
  ])("refuses a value with %s on its raw text, ahead of every other reason", (_label, value) => {
    expect(parseRestBaseUrl(value)).toEqual({ ok: false, reason: "white_space" });
  });

  it("the refusal carries no part of the value", () => {
    expect(
      JSON.stringify(
        parseRestBaseUrl(`https://user:${URL_PASSWORD}@vault.example/?k=${URL_PASSWORD}`),
      ).includes(URL_PASSWORD),
    ).toBe(false);
  });
});
