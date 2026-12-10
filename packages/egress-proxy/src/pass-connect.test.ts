import { describe, expect, it } from "vitest";
import { TokenPrincipalType, proxySocketCaller } from "@harpoc/shared";
import type { CallerContext } from "@harpoc/shared";
import {
  parsePassConnectDenyEntry,
  parsePassConnectEntry,
  passConnectAdmits,
  passConnectDeniedWhole,
  passConnectDenies,
  passConnectEntryText,
  passConnectSpec,
} from "./pass-connect.js";
import type { PassConnectDenyEntry, PassConnectEntry, PassConnectSpec } from "./pass-connect.js";

/** The entries a spec's `hosts=` would hold, each through the grammar. */
function entries(...texts: string[]): PassConnectEntry[] {
  return texts.map((text) => {
    const entry = parsePassConnectEntry(text);
    if (entry === undefined) throw new Error(`not an entry: ${text}`);
    return entry;
  });
}

const hostsEntry = (text: string): PassConnectEntry => entries(text)[0] as PassConnectEntry;

/** The entries a spec's `deny=` would hold, each through its reader. */
function denied(...texts: string[]): PassConnectDenyEntry[] {
  return texts.map((text) => {
    const entry = parsePassConnectDenyEntry(text);
    if (entry === undefined) throw new Error(`not a deny entry: ${text}`);
    return entry;
  });
}

/** A spec under `hosts=*` whose `deny=` holds `texts`. */
const denying = (...texts: string[]): PassConnectSpec => ({
  agent: "agent-a",
  entries: entries("*"),
  deny: denied(...texts),
});

/** A host as `URL.hostname` spells it — the form the match is handed. */
const spelled = (host: string): string => new URL(`https://${host}/`).hostname;

describe("parsePassConnectEntry — <host>[:<port>], the host *, *.<suffix>, a name or an address", () => {
  it.each([
    ["*", "*", 443],
    ["*.example.com", "*.example.com", 443],
    ["example.com", "example.com", 443],
    ["example.com:8443", "example.com", 8443],
    ["203.0.113.7", "203.0.113.7", 443],
    ["[2001:db8::1]:443", "[2001:db8::1]", 443],
    ["*:8443", "*", 8443],
  ])("%j parses to host %j, port %i", (text, host, port) => {
    expect(parsePassConnectEntry(text)).toStrictEqual({ host, port });
  });

  it.each([
    ["Example.COM", "example.com", 443],
    ["*.EXAMPLE.com:8443", "*.example.com", 8443],
    ["bücher.example", "xn--bcher-kva.example", 443],
    ["0x7f.1", "127.0.0.1", 443],
    ["2130706433", "127.0.0.1", 443],
    ["[2001:DB8:0::1]", "[2001:db8::1]", 443],
    ["[::ffff:127.0.0.1]", "[::ffff:7f00:1]", 443],
  ])("an unusual spelling, %j, is held as URL spells it: %j", (text, host, port) => {
    expect(parsePassConnectEntry(text)).toStrictEqual({ host, port });
  });

  it.each([
    ["an empty text", ""],
    ["a wildcard without a suffix", "*."],
    ["a wildcard inside a label", "a*b.com"],
    ["a second wildcard", "*.*.example.com"],
    ["a wildcard over an address", "*.203.0.113.7"],
    ["port 0", "example.com:0"],
    ["port 65536", "example.com:65536"],
    ["a port with a leading zero", "example.com:0443"],
    ["an empty port", "example.com:"],
    ["a scheme", "https://example.com"],
    ["a path", "example.com/path"],
    ["a userinfo", "user@example.com"],
    ["an IPv6 literal without brackets", "2001:db8::1"],
    ["a zone in an IPv6 literal", "[fe80::1%25eth0]"],
    ["a tab URL would drop", "exa\tmple.com"],
    ["a percent escape URL would decode", "ex%61mple.com"],
    ["a leading space", " example.com"],
    ["a backslash", "example.com\\x"],
  ])("refused: %s (%j)", (_title, text) => {
    expect(parsePassConnectEntry(text)).toBeUndefined();
  });

  it.each([
    ["a trailing dot", "example.com."],
    ["a wildcard over a name with a trailing dot", "*.example.com."],
    ["an exclamation mark", "exa!mple.com"],
    ["a tilde", "a~b.example"],
    ["a fullwidth asterisk, which URL spells *", "\uff0a"],
    ["a fullwidth asterisk over a suffix", "\uff0a.example.com"],
  ])(
    "refused, as a host the CONNECT grammar can never name once URL has spelled it: %s (%j)",
    (_title, text) => {
      expect(parsePassConnectEntry(text)).toBeUndefined();
    },
  );
});

describe("passConnectAdmits — a host as URL spells it, at a port", () => {
  it("* admits any name at 443 and no address", () => {
    const any = entries("*");
    expect(passConnectAdmits(any, "api.example.com", 443)).toBe(true);
    expect(passConnectAdmits(any, "localhost", 443)).toBe(true);
    expect(passConnectAdmits(any, "api.example.com", 8443)).toBe(false);
    expect(passConnectAdmits(any, "203.0.113.7", 443)).toBe(false);
    expect(passConnectAdmits(any, "[2001:db8::1]", 443)).toBe(false);
  });

  it("*.example.com admits a name under the suffix and neither the suffix itself, a name that only ends in its letters, nor an address", () => {
    const under = entries("*.example.com");
    expect(passConnectAdmits(under, "a.example.com", 443)).toBe(true);
    expect(passConnectAdmits(under, "a.b.example.com", 443)).toBe(true);
    expect(passConnectAdmits(under, "example.com", 443)).toBe(false);
    expect(passConnectAdmits(under, "badexample.com", 443)).toBe(false);
    expect(passConnectAdmits(under, "203.0.113.7", 443)).toBe(false);
  });

  it("an address is admitted only by its own entry", () => {
    expect(passConnectAdmits(entries("203.0.113.7"), "203.0.113.7", 443)).toBe(true);
    expect(passConnectAdmits(entries("203.0.113.8"), "203.0.113.7", 443)).toBe(false);
    expect(passConnectAdmits(entries("[2001:db8::1]"), "[2001:db8::1]", 443)).toBe(true);
    expect(passConnectAdmits(entries("*", "*.example.com"), "203.0.113.7", 443)).toBe(false);
  });

  it("a name is admitted at its entry's port alone", () => {
    const tls = entries("example.com:8443");
    expect(passConnectAdmits(tls, "example.com", 8443)).toBe(true);
    expect(passConnectAdmits(tls, "example.com", 443)).toBe(false);
  });

  it("a target in upper case is matched as URL spells it", () => {
    expect(passConnectAdmits(entries("*.example.com"), spelled("API.Example.COM"), 443)).toBe(true);
    expect(passConnectAdmits(entries("example.com"), spelled("EXAMPLE.com"), 443)).toBe(true);
  });

  it("a trailing dot is kept as URL spells it, and no entry admits such a name", () => {
    const dotted = spelled("a.example.com.");
    expect(dotted).toBe("a.example.com.");
    expect(passConnectAdmits(entries("a.example.com"), dotted, 443)).toBe(false);
    expect(passConnectAdmits(entries("*.example.com"), dotted, 443)).toBe(false);
  });

  it("an address URL rewrites (0x7f.1, 2130706433, an IPv4-mapped IPv6 literal) is matched as the address, never by a wildcard", () => {
    expect(passConnectAdmits(entries("127.0.0.1"), spelled("0x7f.1"), 443)).toBe(true);
    expect(passConnectAdmits(entries("127.0.0.1"), spelled("2130706433"), 443)).toBe(true);
    expect(passConnectAdmits(entries("*"), spelled("0x7f.1"), 443)).toBe(false);
    expect(passConnectAdmits(entries("[::ffff:127.0.0.1]"), spelled("[::ffff:7f00:1]"), 443)).toBe(
      true,
    );
    expect(passConnectAdmits(entries("*"), spelled("[::ffff:127.0.0.1]"), 443)).toBe(false);
  });

  it("no entry admits nothing", () => {
    expect(passConnectAdmits([], "example.com", 443)).toBe(false);
  });
});

describe("passConnectSpec — the spec that names the caller's agent", () => {
  const AGENT_SPEC: PassConnectSpec = { agent: "agent-a", entries: entries("*"), tunnels: 2 };
  const OTHER_SPEC: PassConnectSpec = { agent: "agent-b", entries: entries("*"), rate: 3 };
  const SPECS = [AGENT_SPEC, OTHER_SPEC];
  const caller = (principal_type: TokenPrincipalType, principal_id: string): CallerContext => ({
    principal_type,
    principal_id,
    interface: "proxy",
  });

  it("an agent's caller, by a token or without one, gets the spec of its name, numbers and all", () => {
    expect(passConnectSpec(SPECS, caller(TokenPrincipalType.AGENT, "agent-a"))).toBe(AGENT_SPEC);
    expect(passConnectSpec(SPECS, caller(TokenPrincipalType.AGENT, "agent-b"))).toBe(OTHER_SPEC);
    expect(passConnectSpec(SPECS, proxySocketCaller("agent-a", ["api-key"], "uid"))).toBe(
      AGENT_SPEC,
    );
  });

  it.each([
    ["a tool subject of the spec's spelling", caller(TokenPrincipalType.TOOL, "agent-a")],
    ["a user subject of the spec's spelling", caller(TokenPrincipalType.USER, "agent-a")],
    ["an agent no spec names", caller(TokenPrincipalType.AGENT, "agent-c")],
    ["an agent whose name differs in case", caller(TokenPrincipalType.AGENT, "Agent-A")],
  ])("%s gets none", (_title, who) => {
    expect(passConnectSpec(SPECS, who)).toBeUndefined();
  });

  it("no spec names nobody", () => {
    expect(passConnectSpec([], caller(TokenPrincipalType.AGENT, "agent-a"))).toBeUndefined();
  });
});

describe("parsePassConnectDenyEntry — a name or *.<suffix> as URL spells it, its port only where written", () => {
  it.each([
    ["downloads.claude.ai", { host: "downloads.claude.ai" }],
    ["Downloads.Claude.AI:8443", { host: "downloads.claude.ai", port: 8443 }],
    ["*.claude.ai", { host: "*.claude.ai" }],
    ["intranet", { host: "intranet" }],
    ["a_b.example", { host: "a_b.example" }],
    ["bücher.example", { host: "xn--bcher-kva.example" }],
  ])("%j reads as %j", (text, entry) => {
    expect(parsePassConnectDenyEntry(text)).toStrictEqual(entry);
  });

  it.each([
    ["the wildcard alone", "*"],
    ["an address", "203.0.113.5"],
    ["an address in a hex spelling", "0x7f.1"],
    ["a bracketed IPv6 literal", "[2001:db8::1]"],
    ["a trailing dot", "a.example."],
    ["a fullwidth asterisk before the suffix", "＊.example"],
    ["a port with a leading zero", "a.example:0443"],
    ["a port above 65535", "a.example:70000"],
    ["the empty text", ""],
  ])("refused: %s (%j)", (_title, text) => {
    expect(parsePassConnectDenyEntry(text)).toBeUndefined();
  });
});

describe("passConnectDenies — a host as URL spells it, its trailing dots dropped, at a port; never an address", () => {
  it("an entry without a port denies its name at 443 and at 8443", () => {
    const spec = denying("downloads.claude.ai");
    expect(passConnectDenies(spec, "downloads.claude.ai", 443)).toBe(true);
    expect(passConnectDenies(spec, "downloads.claude.ai", 8443)).toBe(true);
  });

  it("an entry with :443 denies its name at 443 and not at 8443", () => {
    const spec = denying("downloads.claude.ai:443");
    expect(passConnectDenies(spec, "downloads.claude.ai", 443)).toBe(true);
    expect(passConnectDenies(spec, "downloads.claude.ai", 8443)).toBe(false);
  });

  it("*.claude.ai denies downloads.claude.ai and a.b.claude.ai, neither evilclaude.ai nor claude.ai", () => {
    const spec = denying("*.claude.ai");
    expect(passConnectDenies(spec, "downloads.claude.ai", 443)).toBe(true);
    expect(passConnectDenies(spec, "a.b.claude.ai", 443)).toBe(true);
    expect(passConnectDenies(spec, "evilclaude.ai", 443)).toBe(false);
    expect(passConnectDenies(spec, "claude.ai", 443)).toBe(false);
  });

  it("claude.ai denies itself and neither notclaude.ai nor downloads.claude.ai", () => {
    const spec = denying("claude.ai");
    expect(passConnectDenies(spec, "claude.ai", 443)).toBe(true);
    expect(passConnectDenies(spec, "notclaude.ai", 443)).toBe(false);
    expect(passConnectDenies(spec, "downloads.claude.ai", 443)).toBe(false);
  });

  it.each([
    ["one trailing dot", "downloads.claude.ai."],
    ["two trailing dots", "downloads.claude.ai.."],
  ])("a host with %s is denied as the name without them (%j)", (_title, host) => {
    expect(passConnectDenies(denying("downloads.claude.ai"), host, 443)).toBe(true);
  });

  it("an address is denied by no entry, not even one no reader gives that names it", () => {
    const spec: PassConnectSpec = {
      agent: "agent-a",
      entries: entries("*"),
      deny: [{ host: "203.0.113.5" }, { host: "*.0.113.5" }],
    };
    expect(passConnectDenies(spec, "203.0.113.5", 443)).toBe(false);
  });

  it("a spec without deny denies nothing", () => {
    const spec: PassConnectSpec = { agent: "agent-a", entries: entries("*") };
    expect(passConnectDenies(spec, "downloads.claude.ai", 443)).toBe(false);
  });
});

describe("passConnectDeniedWhole — whether deny leaves nothing of a hosts entry", () => {
  it("downloads.example.com:443 is denied whole by downloads.example.com and by *.example.com, not by downloads.example.com:8443", () => {
    const entry = hostsEntry("downloads.example.com:443");
    expect(passConnectDeniedWhole(entry, denied("downloads.example.com"))).toBe(true);
    expect(passConnectDeniedWhole(entry, denied("*.example.com"))).toBe(true);
    expect(passConnectDeniedWhole(entry, denied("downloads.example.com:8443"))).toBe(false);
  });

  it("*.a.example.com and *.example.com are denied whole by *.example.com", () => {
    const deny = denied("*.example.com");
    expect(passConnectDeniedWhole(hostsEntry("*.a.example.com"), deny)).toBe(true);
    expect(passConnectDeniedWhole(hostsEntry("*.example.com"), deny)).toBe(true);
  });

  it("*.example.com is not denied whole by downloads.example.com: the carve-out", () => {
    expect(
      passConnectDeniedWhole(hostsEntry("*.example.com"), denied("downloads.example.com")),
    ).toBe(false);
  });

  it("* and an address are denied whole by nothing, not even entries no reader gives", () => {
    const deny = [
      ...denied("*.example.com", "downloads.example.com"),
      { host: "*" },
      { host: "203.0.113.5" },
      { host: "*.0.113.5" },
    ];
    expect(passConnectDeniedWhole(hostsEntry("*"), deny)).toBe(false);
    expect(passConnectDeniedWhole(hostsEntry("203.0.113.5"), deny)).toBe(false);
  });
});

describe("passConnectEntryText — an entry as the trail writes it", () => {
  it.each([
    ["a hosts entry", { host: "a.example", port: 443 }, "a.example:443"],
    [
      "a hosts entry of an IPv6 literal",
      { host: "[2001:db8::1]", port: 8443 },
      "[2001:db8::1]:8443",
    ],
    ["a deny entry without a port", { host: "*.a.example" }, "*.a.example"],
    ["a deny entry with a port", { host: "a.example", port: 8443 }, "a.example:8443"],
  ])("%s: %j is written %j", (_title, entry, text) => {
    expect(passConnectEntryText(entry)).toBe(text);
  });
});
