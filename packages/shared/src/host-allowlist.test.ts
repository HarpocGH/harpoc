import { describe, expect, it } from "vitest";
import { ErrorCode, VaultError } from "./errors.js";
import {
  assertBindAllowed,
  buildAllowedHostSet,
  checkRequestHost,
  isLoopbackAddress,
  isLoopbackBindHost,
  isLoopbackName,
  isLoopbackSshHost,
  isPlainUpstreamHost,
  LOOPBACK_BIND_HOSTS,
  LOOPBACK_URL_HOSTS,
  normalizeAllowedHost,
  parseHostHeader,
  parseOriginHeader,
} from "./host-allowlist.js";

describe("isLoopbackBindHost", () => {
  it.each(["127.0.0.1", "::1", "localhost", "LOCALHOST", " 127.0.0.1 "])(
    "%j is loopback",
    (host) => {
      expect(isLoopbackBindHost(host)).toBe(true);
    },
  );

  it.each(["0.0.0.0", "::", "192.168.1.5", "vault.example", "", "127.0.0.2"])(
    "%j is not loopback",
    (host) => {
      expect(isLoopbackBindHost(host)).toBe(false);
    },
  );

  it("names exactly the three loopback forms", () => {
    expect([...LOOPBACK_BIND_HOSTS].sort()).toEqual(["127.0.0.1", "::1", "localhost"]);
  });

  it("the URL-form loopback set is the bind-form set with the IPv6 literal bracketed (drift pin)", () => {
    expect(
      [...LOOPBACK_URL_HOSTS].map((h) => (h.startsWith("[") ? h.slice(1, -1) : h)).sort(),
    ).toEqual([...LOOPBACK_BIND_HOSTS].sort());
  });
});

describe("isLoopbackSshHost: the vault host's own loopback forms", () => {
  it.each([
    "localhost",
    "LocalHost",
    "localhost.",
    "db.localhost",
    "127.0.0.1",
    "127.1.2.3",
    "0.0.0.0",
  ])("%j is the vault host's own", (host) => {
    expect(isLoopbackSshHost(host)).toBe(true);
  });

  it.each([
    "127.example",
    "h1.example",
    "10.0.0.5",
    "localhost-1",
    "mylocalhost",
    "localhost.example",
  ])("%j is not", (host) => {
    expect(isLoopbackSshHost(host)).toBe(false);
  });
});

describe("isLoopbackAddress: an address the system answers, judged loopback", () => {
  it.each([
    "127.0.0.1",
    "127.255.0.1",
    "127.0.0.0",
    "127.255.255.255",
    "::1",
    "0:0:0:0:0:0:0:1",
    "0000::0001",
    "::ffff:127.0.0.1",
    "::FFFF:127.1.2.3",
    "::ffff:7f00:1",
    "0:0:0:0:0:ffff:7fff:ffff",
  ])("%j is loopback", (address) => {
    expect(isLoopbackAddress(address)).toBe(true);
  });

  it.each([
    "0.0.0.0",
    "0.1.2.3",
    "::",
    "128.0.0.1",
    "126.255.255.255",
    "fe80::1",
    "fe80::1%lo0",
    "::1%lo0",
    "::2",
    "1::1",
    "::127.0.0.1",
    "::ffff:128.0.0.1",
    "::ffff:8000:1",
    "::fffe:127.0.0.1",
    "203.0.113.7",
    "10.0.0.1",
    "[::1]",
    "127.0.0.01",
    "127.0.0.256",
    "127.0.0",
    "127.0.0.1.",
    " 127.0.0.1",
    "127.1",
    "1:2:3:4:5:6:7:8:9",
    ":::1",
    "::1::",
    "localhost",
    "",
  ])("%j is not", (address) => {
    expect(isLoopbackAddress(address)).toBe(false);
  });
});

describe("isLoopbackName: the name `localhost`, which the system resolves", () => {
  it.each(["localhost", "LOCALHOST", "LocalHost"])("%j is the name", (host) => {
    expect(isLoopbackName(host)).toBe(true);
  });

  it.each([
    "localhost.",
    "foo.localhost",
    "localhost.localdomain",
    "localhost-1",
    " localhost",
    "127.0.0.1",
    "::1",
    "[::1]",
    "",
  ])("%j is not", (host) => {
    expect(isLoopbackName(host)).toBe(false);
  });
});

describe("isPlainUpstreamHost", () => {
  it.each(["127.0.0.1", "[::1]"])("%j is a plain upstream host", (hostname) => {
    expect(isPlainUpstreamHost(hostname)).toBe(true);
  });

  it.each([
    "localhost",
    "LOCALHOST",
    "::1",
    "127.0.0.2",
    "127.1",
    "[::ffff:7f00:1]",
    "[0:0:0:0:0:0:0:1]",
    " 127.0.0.1",
    "127.0.0.1 ",
    "0.0.0.0",
    "",
  ])("%j is not", (hostname) => {
    expect(isPlainUpstreamHost(hostname)).toBe(false);
  });
});

describe("normalizeAllowedHost", () => {
  it.each([
    ["Vault.Example", "vault.example"],
    [" vault.example ", "vault.example"],
    ["10.0.0.5", "10.0.0.5"],
    ["[::1]", "::1"],
    ["fe80::1", "fe80::1"],
    ["2001:db8:0:0:0:0:0:1", "2001:db8:0:0:0:0:0:1"],
  ])("%j → %j", (entry, expected) => {
    expect(normalizeAllowedHost(entry)).toBe(expected);
  });

  it.each([
    "",
    "vault.example:3000",
    "https://vault.example",
    "vault.example/path",
    "a b",
    "[::1",
    "-port",
    "--port",
  ])("%j is refused (a scheme, a path, a port, a leading hyphen or a stray character)", (entry) => {
    expect(normalizeAllowedHost(entry)).toBeNull();
  });
});

describe("parseHostHeader", () => {
  it.each([
    ["vault.example", "vault.example"],
    ["Vault.Example:3001", "vault.example"],
    ["127.0.0.1:3000", "127.0.0.1"],
    ["[::1]:3001", "::1"],
    ["[::1]", "::1"],
    ["localhost", "localhost"],
  ])("%j → %j", (value, expected) => {
    expect(parseHostHeader(value)).toBe(expected);
  });

  it.each([undefined, "", "vault.example:abc", "[::1", "evil.example/x", "a b", ":3000", "[::1]x"])(
    "%j is unparsable",
    (value) => {
      expect(parseHostHeader(value)).toBeNull();
    },
  );
});

describe("parseOriginHeader", () => {
  it.each([
    ["http://vault.example:3000", "vault.example"],
    ["https://Vault.Example", "vault.example"],
    ["https://[::1]:8443", "::1"],
    ["http://127.0.0.1:3001", "127.0.0.1"],
  ])("%j → %j", (value, expected) => {
    expect(parseOriginHeader(value)).toBe(expected);
  });

  it.each([undefined, "null", "not a url", "", 'foo://a"b', "foo:bar"])(
    "%j is unparsable",
    (value) => {
      expect(parseOriginHeader(value)).toBeNull();
    },
  );
});

describe("buildAllowedHostSet", () => {
  it("adds the loopback names on a loopback bind", () => {
    const set = buildAllowedHostSet("127.0.0.1", ["Vault.Example"]);
    expect([...set].sort()).toEqual(["127.0.0.1", "::1", "localhost", "vault.example"]);
  });

  it("holds exactly the entries on a non-loopback bind", () => {
    expect([...buildAllowedHostSet("0.0.0.0", ["vault.example", "[::1]"])].sort()).toEqual([
      "::1",
      "vault.example",
    ]);
  });

  it("a loopback bind with no entries allows the three loopback names", () => {
    expect([...buildAllowedHostSet("localhost", [])].sort()).toEqual([
      "127.0.0.1",
      "::1",
      "localhost",
    ]);
  });
});

describe("buildAllowedHostSet: the address bound under the name localhost", () => {
  const LOOPBACK_NAMES = [...LOOPBACK_BIND_HOSTS];

  it.each([
    ["127.0.0.2", "127.0.0.2"],
    ["127.255.255.254", "127.255.255.254"],
    ["::ffff:127.0.0.1", "::ffff:7f00:1"],
    ["::FFFF:127.0.0.2", "::ffff:7f00:2"],
    ["0:0:0:0:0:ffff:7f00:3", "::ffff:7f00:3"],
  ])(
    "%j joins the three names as a browser writes it, %j, and nothing else does",
    (bound, name) => {
      expect([...buildAllowedHostSet("localhost", [], bound)].sort()).toEqual(
        [...LOOPBACK_NAMES, name].sort(),
      );
      expect([...buildAllowedHostSet("localhost", ["vault.example"], bound)].sort()).toEqual(
        [...LOOPBACK_NAMES, name, "vault.example"].sort(),
      );
    },
  );

  it.each(["LOCALHOST", " localhost "])("%j is the name", (host) => {
    expect(buildAllowedHostSet(host, [], "127.0.0.2").has("127.0.0.2")).toBe(true);
  });

  it("::1 in its long spelling adds nothing to the three names", () => {
    expect([...buildAllowedHostSet("localhost", [], "0:0:0:0:0:0:0:1")].sort()).toEqual(
      [...LOOPBACK_NAMES].sort(),
    );
  });

  it.each([
    "127.0.0.1",
    "::1",
    "[::1]",
    "127.0.0.2",
    "::ffff:127.0.0.2",
    "0.0.0.0",
    "::",
    "localhost.",
    "vault.localhost",
    "vault.example",
  ])("a host given as %j, which is not the name, gets nothing for the address bound", (host) => {
    expect([...buildAllowedHostSet(host, ["vault.example"], "127.0.0.2")]).toEqual([
      ...buildAllowedHostSet(host, ["vault.example"]),
    ]);
  });

  it.each([
    "203.0.113.7",
    "0.0.0.0",
    "::",
    "fe80::1",
    "::ffff:203.0.113.7",
    "::127.0.0.2",
    "evil.example",
  ])("%j, which is no loopback address, is not admitted under the name either", (bound) => {
    expect([...buildAllowedHostSet("localhost", [], bound)].sort()).toEqual(
      [...LOOPBACK_NAMES].sort(),
    );
  });

  it.each([
    ["127.0.0.2", "127.0.0.2"],
    ["::ffff:127.0.0.1", "[::ffff:7f00:1]"],
  ])(
    "bound to %s, a Host and an Origin of %s are taken with any port and without one",
    (bound, host) => {
      const allowed = buildAllowedHostSet("localhost", [], bound);
      for (const authority of [host, `${host}:3000`, `${host}:443`]) {
        expect(checkRequestHost({ host: authority }, allowed)).toEqual({ ok: true });
        expect(
          checkRequestHost({ host: authority, origin: `http://${authority}` }, allowed),
        ).toEqual({ ok: true });
      }
    },
  );

  it.each([
    ["another address of 127.0.0.0/8", "127.0.0.3:3000", "127.0.0.3"],
    ["the bound address mapped", "[::ffff:7f00:2]:3000", "::ffff:7f00:2"],
    ["a foreign name", "evil.example:3000", "evil.example"],
    ["a name that begins with the address", "127.0.0.2.evil.example", "127.0.0.2.evil.example"],
  ])("bound to 127.0.0.2, %s is refused on Host and on Origin", (_case, authority, hostname) => {
    const allowed = buildAllowedHostSet("localhost", [], "127.0.0.2");
    expect(checkRequestHost({ host: authority }, allowed)).toEqual({
      ok: false,
      header: "Host",
      hostname,
    });
    expect(
      checkRequestHost({ host: "127.0.0.2:3000", origin: `http://${authority}` }, allowed),
    ).toEqual({ ok: false, header: "Origin", hostname });
  });
});

describe("checkRequestHost", () => {
  const allowed = buildAllowedHostSet("127.0.0.1", ["vault.example"]);

  it("accepts an allowed Host with or without a port, and no Origin", () => {
    expect(checkRequestHost({ host: "vault.example:3000" }, allowed)).toEqual({
      ok: true,
    });
    expect(checkRequestHost({ host: "127.0.0.1:3000" }, allowed)).toEqual({
      ok: true,
    });
    expect(checkRequestHost({ host: "localhost" }, allowed)).toEqual({
      ok: true,
    });
  });

  it("refuses a missing, unparsable or unlisted Host, naming the parsed hostname only", () => {
    expect(checkRequestHost({}, allowed)).toEqual({
      ok: false,
      header: "Host",
      hostname: null,
    });
    expect(checkRequestHost({ host: "a b" }, allowed)).toEqual({
      ok: false,
      header: "Host",
      hostname: null,
    });
    expect(checkRequestHost({ host: "evil.example:3000" }, allowed)).toEqual({
      ok: false,
      header: "Host",
      hostname: "evil.example",
    });
  });

  it("checks Origin only when present, against the same set", () => {
    expect(
      checkRequestHost({ host: "vault.example", origin: "https://vault.example" }, allowed),
    ).toEqual({ ok: true });
    expect(
      checkRequestHost({ host: "vault.example", origin: "http://evil.example" }, allowed),
    ).toEqual({
      ok: false,
      header: "Origin",
      hostname: "evil.example",
    });
    expect(checkRequestHost({ host: "vault.example", origin: "null" }, allowed)).toEqual({
      ok: false,
      header: "Origin",
      hostname: null,
    });
    // A non-special scheme's authority is barely validated by `URL`, so the
    // hostname is gated by the same character class as `Host` — the refusal
    // reports no hostname rather than carrying `a"b` into the 403.
    expect(checkRequestHost({ host: "vault.example", origin: 'foo://a"b' }, allowed)).toEqual({
      ok: false,
      header: "Origin",
      hostname: null,
    });
  });

  const bypassShapes: Array<[string, string, string | null, string, string | null]> = [
    [
      "a trailing dot",
      "vault.example.",
      "vault.example.",
      "https://vault.example.",
      "vault.example.",
    ],
    ["an IPv6 zone id", "[fe80::1%25eth0]", null, "https://[fe80::1%25eth0]", null],
    [
      "a unicode homograph",
      "v\u0430ult.example",
      null,
      "https://v\u0430ult.example",
      "xn--vult-53d.example",
    ],
    [
      "a name the listed one prefixes",
      "vault.example.evil.net",
      "vault.example.evil.net",
      "https://vault.example.evil.net",
      "vault.example.evil.net",
    ],
    [
      "a name the listed one suffixes",
      "evil-vault.example",
      "evil-vault.example",
      "https://evil-vault.example",
      "evil-vault.example",
    ],
    ["an unbracketed IPv6 literal", "::1", null, "https://::1", null],
  ];

  it.each(bypassShapes)(
    "refuses %s on Host and on Origin",
    (_shape, host, hostHostname, origin, originHostname) => {
      expect(checkRequestHost({ host }, allowed)).toEqual({
        ok: false,
        header: "Host",
        hostname: hostHostname,
      });
      expect(checkRequestHost({ host: "vault.example", origin }, allowed)).toEqual({
        ok: false,
        header: "Origin",
        hostname: originHostname,
      });
    },
  );
});

describe("assertBindAllowed", () => {
  it("refuses a non-loopback bind with no allowed host", () => {
    let thrown: unknown;
    try {
      assertBindAllowed("0.0.0.0", []);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(VaultError);
    expect((thrown as VaultError).code).toBe(ErrorCode.INVALID_INPUT);
    expect((thrown as VaultError).message).toBe(
      "A non-loopback bind (0.0.0.0) requires --allowed-host <name> naming every host name clients use to reach this listener (repeatable); loopback binds allow 127.0.0.1, ::1 and localhost automatically",
    );
  });

  it("refuses an invalid entry on any bind", () => {
    let thrown: unknown;
    try {
      assertBindAllowed("127.0.0.1", ["vault.example:3000"]);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(VaultError);
    expect((thrown as VaultError).code).toBe(ErrorCode.INVALID_INPUT);
    expect((thrown as VaultError).message).toBe(
      'Invalid allowed host "vault.example:3000": a host name or IP address, without scheme, path or port',
    );
  });

  it("accepts a non-loopback bind with an entry, and a loopback bind with none", () => {
    expect(() => assertBindAllowed("0.0.0.0", ["vault.example"])).not.toThrow();
    expect(() => assertBindAllowed("127.0.0.1", [])).not.toThrow();
    expect(() => assertBindAllowed("::1", ["extra.example"])).not.toThrow();
  });
});
