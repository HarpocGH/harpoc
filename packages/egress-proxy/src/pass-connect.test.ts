import { describe, expect, it } from "vitest";
import { TokenPrincipalType, proxySocketCaller } from "@harpoc/shared";
import type { CallerContext } from "@harpoc/shared";
import { parsePassConnectEntry, passConnectAdmits, passConnectSpec } from "./pass-connect.js";
import type { PassConnectEntry, PassConnectSpec } from "./pass-connect.js";

/** The entries a spec's `hosts=` would hold, each through the grammar. */
function entries(...texts: string[]): PassConnectEntry[] {
  return texts.map((text) => {
    const entry = parsePassConnectEntry(text);
    if (entry === undefined) throw new Error(`not an entry: ${text}`);
    return entry;
  });
}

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
    expect(passConnectSpec(SPECS, proxySocketCaller("agent-a", ["api-key"]))).toBe(AGENT_SPEC);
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
