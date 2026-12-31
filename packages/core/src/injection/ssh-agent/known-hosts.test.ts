import { describe, expect, it } from "vitest";
import { fixtureKnownHostsLine, fixturePublicBlob } from "../__fixtures__/agent-client.js";
import { hostsForHostKey, matchKnownHostsLine, pinnedByHybridAlone } from "./known-hosts.js";

const KEY = fixturePublicBlob("ecdsa256_openssh");
const OTHER = fixturePublicBlob("ed25519_openssh");
const line = (hosts: string): string => fixtureKnownHostsLine("ecdsa256_openssh", hosts);

describe("matchKnownHostsLine — the concrete names a pinned line gives a bound host key", () => {
  it("a bare host", () => {
    expect(matchKnownHostsLine(line("git.example.com"), KEY)).toEqual([
      { host: "git.example.com" },
    ]);
  });

  it("a [host]:port name carries its port", () => {
    expect(matchKnownHostsLine(line("[127.0.0.1]:2222"), KEY)).toEqual([
      { host: "127.0.0.1", port: 2222 },
    ]);
  });

  it("an IPv6 literal in brackets", () => {
    expect(matchKnownHostsLine(line("[2001:db8::1]:22"), KEY)).toEqual([
      { host: "2001:db8::1", port: 22 },
    ]);
  });

  it("two names comma-joined (ssh-keyscan's host,address form)", () => {
    expect(matchKnownHostsLine(line("a.example,192.0.2.3"), KEY)).toEqual([
      { host: "a.example" },
      { host: "192.0.2.3" },
    ]);
  });

  it("keeps the pin's spelling (host_allowlist matching lowercases it)", () => {
    expect(matchKnownHostsLine(line("Git.Example.COM"), KEY)).toEqual([
      { host: "Git.Example.COM" },
    ]);
  });

  it("a hybrid key's line names its hosts as any other type's", () => {
    const pinned = fixtureKnownHostsLine("mldsa44_ed25519_openssh", "a.example,[b.example]:2222");
    expect(matchKnownHostsLine(pinned, fixturePublicBlob("mldsa44_ed25519_openssh"))).toEqual([
      { host: "a.example" },
      { host: "b.example", port: 2222 },
    ]);
    expect(matchKnownHostsLine(pinned, KEY)).toEqual([]);
  });

  it("a CRLF-terminated line and a trailing comment", () => {
    expect(matchKnownHostsLine(`${line("a.example")} harpoc pin\r\n`, KEY)).toEqual([
      { host: "a.example" },
    ]);
  });

  it("a 4096-byte line (the schema's bound) still matches", () => {
    const base = `${line("a.example")} `;
    const full = base + "c".repeat(4096 - base.length);
    expect(full.length).toBe(4096);
    expect(matchKnownHostsLine(full, KEY)).toEqual([{ host: "a.example" }]);
  });

  it("an unpadded base64 key reads as the padded one", () => {
    const padded = line("a.example");
    expect(padded.endsWith("=")).toBe(true);
    expect(matchKnownHostsLine(padded.replace(/=+$/, ""), KEY)).toEqual([{ host: "a.example" }]);
  });

  it("skips the wildcard names of a line and keeps its concrete ones", () => {
    expect(matchKnownHostsLine(line("a.example,*.example,b?.example"), KEY)).toEqual([
      { host: "a.example" },
    ]);
  });

  it("a hashed pattern after a comma names nothing", () => {
    const hashed = "|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988QV0VE8wmZL7suNrYQLITLCg=";
    expect(matchKnownHostsLine(line(`a.example,${hashed}`), KEY)).toEqual([{ host: "a.example" }]);
  });

  it.each([
    ["another key", line("a.example"), OTHER],
    [
      "a keytype field that does not name the key",
      line("a.example").replace("ecdsa-sha2-nistp256", "ssh-ed25519"),
      KEY,
    ],
    ["an @cert-authority line", `@cert-authority ${line("*.example")}`, KEY],
    ["an @revoked line", `@revoked ${line("a.example")}`, KEY],
    ["an unknown marker", `@trusted ${line("a.example")}`, KEY],
    ["a hashed name", line("|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988QV0VE8wmZL7suNrYQLITLCg="), KEY],
    ["a line holding a negation", line("a.example,!b.example"), KEY],
    ["a wildcard-only line", line("*"), KEY],
    ["a bracketed name without a port", line("[a.example]"), KEY],
    ["port 0", line("[a.example]:0"), KEY],
    ["port 65536", line("[a.example]:65536"), KEY],
    ["a stray bracket", line("a.example]"), KEY],
    ["a comment line", `# ${line("a.example")}`, KEY],
    ["an empty line", "", KEY],
    ["a line without a key", "a.example ecdsa-sha2-nistp256", KEY],
    ["a key that is not base64", "a.example ecdsa-sha2-nistp256 not*base64", KEY],
  ])("gives no name for %s", (_label, text, key) => {
    expect(matchKnownHostsLine(text, key)).toEqual([]);
  });
});

describe("hostsForHostKey — over a secret's pin list", () => {
  it("collects every line's names in pin order, each once", () => {
    const lines = [
      fixtureKnownHostsLine("ed25519_openssh", "other.example"),
      line("a.example,[a.example]:2222"),
      line("A.EXAMPLE,b.example"),
    ];
    expect(hostsForHostKey(lines, KEY)).toEqual([
      { host: "a.example" },
      { host: "a.example", port: 2222 },
      { host: "b.example" },
    ]);
  });

  it("keeps a look-alike and its ASCII sibling on one line apart (ASCII fold only)", () => {
    expect(hostsForHostKey([line("\u212Aexample.com,kexample.com")], KEY)).toEqual([
      { host: "\u212Aexample.com" },
      { host: "kexample.com" },
    ]);
  });

  it("keeps a look-alike and its ASCII sibling on two lines apart (ASCII fold only)", () => {
    expect(hostsForHostKey([line("\u212Aexample.com"), line("kexample.com")], KEY)).toEqual([
      { host: "\u212Aexample.com" },
      { host: "kexample.com" },
    ]);
  });

  it("still gives an ASCII case variant once", () => {
    expect(hostsForHostKey([line("Example.com,example.com")], KEY)).toEqual([
      { host: "Example.com" },
    ]);
  });

  it("gives nothing when an @revoked line holds the key, whatever else the list pins", () => {
    expect(hostsForHostKey([line("a.example"), `@revoked ${line("old.example")}`], KEY)).toEqual(
      [],
    );
  });

  it("gives nothing for a key no line pins", () => {
    expect(hostsForHostKey([line("a.example")], OTHER)).toEqual([]);
  });
});

describe("pinnedByHybridAlone — whether every pin ssh could meet for a host and port is a hybrid key", () => {
  const HOST = "h1.example";
  const HASHED = "|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988QV0VE8wmZL7suNrYQLITLCg=";
  const hybrid = (hosts: string): string => fixtureKnownHostsLine("mldsa44_ed25519_openssh", hosts);
  const ed25519 = (hosts: string): string => fixtureKnownHostsLine("ed25519_openssh", hosts);
  const SPACED = ` \t${hybrid(HOST).replaceAll(" ", " \t ")}`;
  const HYBRID_BLOB = fixturePublicBlob("mldsa44_ed25519_openssh");
  const ofBlob = (blob: Buffer): string => `${HOST} ssh-mldsa44-ed25519 ${blob.toString("base64")}`;

  it.each<[string, string, number, string[]]>([
    ["a bare name at port 22", HOST, 22, [hybrid(HOST)]],
    ["blanks and tabs in front of a line and between its fields", HOST, 22, [SPACED]],
    [
      "a hybrid line with a port ssh does not write, beside the one it does",
      HOST,
      2222,
      [hybrid(`[${HOST}]:02222`), hybrid(`[${HOST}]:2222`)],
    ],
    ["a [host]:port name at another port", HOST, 2222, [hybrid(`[${HOST}]:2222`)]],
    ["one name of a line's several", HOST, 22, [hybrid(`other.example,${HOST},192.0.2.3`)]],
    ["a name in another ASCII case", "H1.example", 22, [hybrid("h1.EXAMPLE")]],
    ["the longest name ssh reads beside it", HOST, 22, [hybrid(`${HOST},${"a".repeat(1022)}`)]],
    ["two hybrid lines", HOST, 22, [hybrid(HOST), `${hybrid(HOST)} the next key`]],
    [
      "a hybrid line beside the bare one at another port",
      HOST,
      2222,
      [hybrid(`[${HOST}]:2222`), hybrid(HOST)],
    ],
    [
      "another host's line of another type",
      HOST,
      22,
      [ed25519("other.example,192.0.2.3"), hybrid(HOST)],
    ],
    ["another port's line of another type", HOST, 22, [hybrid(HOST), ed25519(`[${HOST}]:2222`)]],
    [
      "port 22's own line beside another port's",
      HOST,
      2222,
      [hybrid(`[${HOST}]:2222`), ed25519(`[${HOST}]:2022`)],
    ],
    [
      "a comment, an empty line and a line's CRLF",
      HOST,
      22,
      [`# ${ed25519(HOST)}`, " ", "\r", `${hybrid(HOST)}\r`],
    ],
    [
      "several lines in one stored text",
      HOST,
      22,
      [`${ed25519("other.example")}\n# note\n${hybrid(HOST)}\n`],
    ],
    ["an IPv4 address", "192.0.2.3", 22, [hybrid("192.0.2.3")]],
    ["an IPv6 address", "2001:db8::1", 2222, [hybrid("[2001:DB8::1]:2222")]],
  ])("true: %s", (_what, host, port, lines) => {
    expect(pinnedByHybridAlone(lines, host, port)).toBe(true);
  });

  it.each<[string, string, number, string[]]>([
    ["no line", HOST, 22, []],
    ["a hybrid line of another host", HOST, 22, [hybrid("other.example")]],
    ["a hybrid line of another port", HOST, 22, [hybrid(`[${HOST}]:2222`)]],
    ["a hybrid [host]:22, which ssh does not look up", HOST, 22, [hybrid(`[${HOST}]:22`)]],
    ["a hybrid bare name at another port, which names no port", HOST, 2222, [hybrid(HOST)]],
    ["a look-alike of the host", "kexample.com", 22, [hybrid("\u212Aexample.com")]],
    ["a hybrid port with a zero in front", HOST, 2222, [hybrid(`[${HOST}]:02222`)]],
    ["a form feed in front of a hybrid line", HOST, 22, [`\f${hybrid(HOST)}`]],
    ["a vertical tab in front of one", HOST, 22, [`\v${hybrid(HOST)}`]],
    ["a carriage return in front of one", HOST, 22, [`\r${hybrid(HOST)}`]],
    ["a byte order mark in front of one", HOST, 22, [`\uFEFF${hybrid(HOST)}`]],
    ["a no-break space behind a hybrid key", HOST, 22, [`${hybrid(HOST)}\u00A0`]],
    ["a hybrid key cut short", HOST, 22, [ofBlob(HYBRID_BLOB.subarray(0, -3))]],
    ["the hybrid type's name alone", HOST, 22, [ofBlob(HYBRID_BLOB.subarray(0, 23))]],
    [
      "bytes behind a hybrid key",
      HOST,
      22,
      [ofBlob(Buffer.concat([HYBRID_BLOB, Buffer.alloc(3)]))],
    ],
    ["a hybrid key's base64 with a padding it does not have", HOST, 22, [`${hybrid(HOST)}==`]],
    [
      "a hybrid line with a name longer than ssh reads",
      HOST,
      22,
      [hybrid(`${HOST},${"a".repeat(1023)}`)],
    ],
    ["the host's line of another type", HOST, 22, [hybrid(HOST), ed25519(HOST)]],
    ["that line first", HOST, 22, [line(HOST), hybrid(HOST)]],
    [
      "the port's line of another type",
      HOST,
      2222,
      [hybrid(`[${HOST}]:2222`), ed25519(`[${HOST}]:2222`)],
    ],
    [
      "the bare name of another type, which ssh turns to at every port",
      HOST,
      2222,
      [hybrid(`[${HOST}]:2222`), ed25519(HOST)],
    ],
    [
      "the host's line of another type behind a line feed in one text",
      HOST,
      22,
      [`${hybrid(HOST)} a comment\n${ed25519(HOST)}`],
    ],
    ["a hashed line", HOST, 22, [hybrid(HOST), ed25519(HASHED)]],
    ["a hashed line of a hybrid key", HOST, 22, [hybrid(HOST), hybrid(HASHED)]],
    ["a hashed name behind a comma", HOST, 22, [hybrid(HOST), ed25519(`other.example,${HASHED}`)]],
    ["a * pattern", HOST, 22, [hybrid(HOST), ed25519("*.example")]],
    ["a ? pattern", HOST, 22, [hybrid(HOST), ed25519("h?.example")]],
    ["a * pattern of a hybrid key", HOST, 22, [hybrid(HOST), hybrid("*")]],
    ["a negated name", HOST, 22, [hybrid(HOST), ed25519("other.example,!third.example")]],
    ["a line without a key", HOST, 22, [hybrid(HOST), "other.example ssh-ed25519"]],
    ["a key that is not base64", HOST, 22, [hybrid(HOST), "other.example ssh-ed25519 not*base64"]],
    ["an unknown marker", HOST, 22, [hybrid(HOST), `@trusted ${ed25519("other.example")}`]],
    [
      "an @cert-authority line of the host",
      HOST,
      22,
      [hybrid(HOST), `@cert-authority ${hybrid(HOST)}`],
    ],
    ["an @revoked line of the host", HOST, 22, [hybrid(HOST), `@revoked ${hybrid(HOST)}`]],
    [
      "the hybrid type on another key's bytes",
      HOST,
      22,
      [ed25519(HOST).replace("ssh-ed25519", "ssh-mldsa44-ed25519")],
    ],
    [
      "an IPv4 address that ssh writes another way",
      "192.0.515",
      22,
      [hybrid("192.0.515"), ed25519("192.0.2.3")],
    ],
    [
      "an IPv4 address as one number",
      "3221225987",
      22,
      [hybrid("3221225987"), ed25519("192.0.2.3")],
    ],
    [
      "an IPv4 address in hexadecimal",
      "0xC0.0.0x203",
      22,
      [hybrid("0xc0.0.0x203"), ed25519("192.0.2.3")],
    ],
    [
      "an IPv6 address that ssh writes another way",
      "2001:db8:0::1",
      22,
      [hybrid("2001:db8:0::1"), ed25519("2001:db8::1")],
    ],
    [
      "an IPv4 address in an IPv6 one",
      "::ffff:c000:203",
      22,
      [hybrid("::ffff:c000:203"), ed25519("::ffff:192.0.2.3")],
    ],
  ])("false: %s", (_what, host, port, lines) => {
    expect(pinnedByHybridAlone(lines, host, port)).toBe(false);
  });
});
