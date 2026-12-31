import { describe, expect, it } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import {
  LETS_ENCRYPT_PRODUCTION,
  LETS_ENCRYPT_STAGING,
  validateAcmeUrl,
  validateDirectoryUrl,
  validateUrlUnder,
} from "./directory.js";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";

const acmeFailed = expect.objectContaining({ code: ErrorCode.CERT_ACME_FAILED });

const messageOf = (url: string): string => {
  try {
    validateDirectoryUrl(url);
  } catch (error) {
    return (error as VaultError).message;
  }
  return "";
};
const outcomeOf = (validate: (url: string) => void, url: string): string => {
  try {
    validate(url);
  } catch (error) {
    return (error as VaultError).code;
  }
  return "admitted";
};
const DIRECTORY_URLS = [
  "https://acme.example.com/dir",
  "https://127.0.0.1:14000/dir",
  "http://localhost:14000/dir",
  "http://127.0.0.1:14000/dir",
  "http://[::1]:14000/dir",
  "http://acme.example.com/dir",
  "http://127.0.0.1.evil.example.com/dir",
  "http://0.0.0.0:14000/dir",
  "ftp://acme.example.com/dir",
  "file:///etc/passwd",
  "not a url",
  "",
];
const QUERY_TOKEN = "SECRET";
const PASSWORD_WITH_AT = "pw@";
const MARKER = "zq-foreign-text-marker";

describe("directory constants", () => {
  it("pins the Let's Encrypt production and staging directory URLs", () => {
    expect(LETS_ENCRYPT_PRODUCTION).toBe("https://acme-v02.api.letsencrypt.org/directory");
    expect(LETS_ENCRYPT_STAGING).toBe("https://acme-staging-v02.api.letsencrypt.org/directory");
  });

  it("accepts its own constants", () => {
    expect(() => validateAcmeUrl(LETS_ENCRYPT_PRODUCTION)).not.toThrow();
    expect(() => validateAcmeUrl(LETS_ENCRYPT_STAGING)).not.toThrow();
  });
});

describe("validateAcmeUrl", () => {
  it("accepts HTTPS on any host", () => {
    for (const url of [
      "https://acme.example.com/directory",
      "https://acme.example.com:8443/dir",
      "https://127.0.0.1:14000/dir",
    ]) {
      expect(() => validateAcmeUrl(url)).not.toThrow();
    }
  });

  it("accepts plain HTTP for 127.0.0.1 and [::1] only", () => {
    for (const url of ["http://127.0.0.1:14000/dir", "http://[::1]:14000/dir"]) {
      expect(() => validateAcmeUrl(url)).not.toThrow();
    }
  });

  it.each(["http://localhost:14000/dir", "http://LOCALHOST/dir", "http://localhost./dir"])(
    "refuses plain HTTP to the name localhost, whose answer it does not see: %s, CERT_ACME_FAILED naming the two literals",
    async (url) => {
      const err = await expectVaultError(() => validateAcmeUrl(url), ErrorCode.CERT_ACME_FAILED);

      expect(err.message).toBe(
        "ACME operation failed: URL must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only)",
      );
    },
  );

  it("control: https://localhost stays admitted, as any HTTPS host", () => {
    expect(() => validateAcmeUrl("https://localhost:14000/dir")).not.toThrow();
  });

  it("rejects plain HTTP on a remote host", () => {
    expect(() => validateAcmeUrl("http://acme.example.com")).toThrow(acmeFailed);
    expect(() => validateAcmeUrl("http://acme.example.com/directory")).toThrow(acmeFailed);
  });

  it("rejects hosts that merely look like loopback", () => {
    for (const url of [
      "http://127.0.0.1.evil.example.com/dir",
      "http://localhost.evil.example.com/dir",
      "http://127.0.0.2:14000/dir",
      "http://0.0.0.0:14000/dir",
    ]) {
      expect(() => validateAcmeUrl(url)).toThrow(acmeFailed);
    }
  });

  it("rejects a non-HTTP scheme and an unparseable URL", () => {
    expect(() => validateAcmeUrl("ftp://acme.example.com/dir")).toThrow(acmeFailed);
    expect(() => validateAcmeUrl("file:///etc/passwd")).toThrow(acmeFailed);
    expect(() => validateAcmeUrl("not a url")).toThrow(acmeFailed);
    expect(() => validateAcmeUrl("")).toThrow(acmeFailed);
  });

  it.each([
    { what: "its scheme", url: `${MARKER}://x/f`, role: "the order response's finalize member" },
    { what: "its host", url: `http://${MARKER}.example/f`, role: undefined },
  ])(
    "names a URL an ACME server named by its role, never by any part of it — the marker in $what",
    async ({ url, role }) => {
      const err = await expectVaultError(
        () => validateAcmeUrl(url, role),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        `ACME operation failed: ${role ?? "URL"} must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only)`,
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );
});

describe("validateUrlUnder", () => {
  const ROLE = "the order response's finalize member";
  const HTTPS_DIRECTORY = "https://acme.example.com/dir";
  const HTTP_DIRECTORY = "http://127.0.0.1:14000/dir";

  it.each([
    "http://127.0.0.1:9/f",
    "http://[::1]:9/f",
    "HTTP://127.0.0.1/f",
    "http://localhost:9/f",
    `http://${MARKER}.example/f`,
    `${MARKER}://x/f`,
  ])(
    "refuses any scheme but HTTPS under an HTTPS directory, on a loopback address too: %s, CERT_ACME_FAILED naming the role alone",
    async (url) => {
      const err = await expectVaultError(
        () => validateUrlUnder(HTTPS_DIRECTORY, url, ROLE),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        `ACME operation failed: ${ROLE} must use HTTPS (plain HTTP is allowed under a plain HTTP directory only)`,
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it.each([HTTPS_DIRECTORY, HTTP_DIRECTORY])(
    "judges any other URL as validateAcmeUrl does, under the directory %s",
    (directoryUrl) => {
      const urls = DIRECTORY_URLS.filter(
        (url) => directoryUrl === HTTP_DIRECTORY || !URL.canParse(url) || url.startsWith("https:"),
      );
      const messageUnder = (validate: (url: string) => void, url: string): string | undefined => {
        try {
          validate(url);
        } catch (error) {
          return (error as VaultError).message;
        }
        return undefined;
      };

      expect(urls).toHaveLength(directoryUrl === HTTP_DIRECTORY ? 12 : 4);
      expect(
        urls.map((url) => messageUnder((u) => validateUrlUnder(directoryUrl, u, ROLE), url)),
      ).toEqual(urls.map((url) => messageUnder((u) => validateAcmeUrl(u, ROLE), url)));
    },
  );
});

describe("validateDirectoryUrl", () => {
  it("names the origin only — never the path, query, fragment or userinfo", () => {
    const message = messageOf(
      `http://user:${PASSWORD_WITH_AT}acme.example.com/dir/secret?token=${QUERY_TOKEN}#frag`,
    );
    expectAbsent(message, QUERY_TOKEN);
    expectAbsent(message, PASSWORD_WITH_AT);
    expect(message).toContain("http://acme.example.com");
    expect(message).not.toContain("secret");
    expect(message).not.toContain("token");
    expect(message).not.toContain("frag");
    expect(message).not.toContain("user");
  });

  it("keeps the path out of a non-HTTP-scheme rejection", () => {
    const file = messageOf("file:///etc/passwd");
    expect(file).toContain("file://");
    expect(file).not.toContain("passwd");
    const ftp = messageOf("ftp://acme.example.com/dir/secret");
    expect(ftp).toContain("ftp://acme.example.com");
    expect(ftp).not.toContain("secret");
  });

  it("echoes nothing at all when the URL will not parse", () => {
    const message = messageOf("http://[bad");
    expect(message).toContain("not parseable");
    expect(message).not.toContain("bad");
  });

  it("refuses a plain-HTTP directory on the name localhost, naming its origin and the two literals", () => {
    expect(messageOf("http://localhost:14000/dir")).toBe(
      "ACME operation failed: URL must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only): http://localhost:14000",
    );
  });

  it("validateDirectoryUrl admits and refuses exactly what validateAcmeUrl does", () => {
    const outcomes = DIRECTORY_URLS.map((url) => ({
      url,
      directory: outcomeOf(validateDirectoryUrl, url),
      acme: outcomeOf(validateAcmeUrl, url),
    }));

    expect(outcomes.filter(({ directory, acme }) => directory !== acme)).toEqual([]);
    expect(outcomes.filter(({ acme }) => acme === "admitted").map(({ url }) => url)).toEqual([
      "https://acme.example.com/dir",
      "https://127.0.0.1:14000/dir",
      "http://127.0.0.1:14000/dir",
      "http://[::1]:14000/dir",
    ]);
  });
});
