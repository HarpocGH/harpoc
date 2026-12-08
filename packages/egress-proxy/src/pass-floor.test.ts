import { BlockList } from "node:net";
import { networkInterfaces } from "node:os";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hostAddresses, refusedAddress } from "./pass-floor.js";
import { interfaceTable as interfaces } from "./__fixtures__/interface-table.js";

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, networkInterfaces: vi.fn(actual.networkInterfaces) };
});

const real = await vi.importActual<typeof import("node:os")>("node:os");

const NONE = new BlockList();

afterEach(() => {
  vi.mocked(networkInterfaces).mockImplementation(real.networkInterfaces);
});

describe("refusedAddress — the non-global ranges core's floor leaves public", () => {
  it.each([
    ["100.64.0.0/10", ["100.64.0.0", "100.127.255.255"], ["100.63.255.255", "100.128.0.0"]],
    ["192.0.0.0/24", ["192.0.0.0", "192.0.0.255"], ["191.255.255.255", "192.0.1.0"]],
    ["198.18.0.0/15", ["198.18.0.0", "198.19.255.255"], ["198.17.255.255", "198.20.0.0"]],
    ["224.0.0.0/4", ["224.0.0.0", "239.255.255.255"], ["223.255.255.255"]],
    ["240.0.0.0/4", ["240.0.0.0", "255.255.255.255"], []],
    ["fec0::/10", ["fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"], ["febf::1"]],
    ["ff00::/8", ["ff00::", "ff02::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"], []],
    [
      "2002::/16",
      ["2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
      ["2001:ffff::1", "2003::"],
    ],
    ["::/96", ["::", "::1", "::808:808", "::8.8.8.8", "::ffff:ffff"], ["::1:0:0"]],
    [
      "::ffff:0:0:0/96",
      ["::ffff:0:0:0", "::ffff:0:a00:1", "::ffff:0:ffff:ffff"],
      ["::fffe:ffff:ffff:ffff", "::1:0:0:0:0"],
    ],
    [
      "64:ff9b:1::/48",
      ["64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"],
      ["64:ff9b:2::", "64:ff9b:0:ffff::"],
    ],
    [
      "2001::/32",
      ["2001::", "2001::1", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff"],
      ["2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:1::1"],
    ],
    [
      "2001:2::/48",
      ["2001:2::", "2001:2::1", "2001:2:0:ffff:ffff:ffff:ffff:ffff"],
      ["2001:1:ffff:ffff:ffff:ffff:ffff:ffff", "2001:2:1::"],
    ],
    [
      "100::/64",
      ["100::", "100::1", "100::ffff:ffff:ffff:ffff"],
      ["ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "100:0:0:1::"],
    ],
    [
      "5f00::/16",
      ["5f00::", "5f00::1", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
      ["5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "5f01::"],
    ],
  ])("%s: %j refused, %j not", (_range, refused, admitted) => {
    expect(refused.filter((address) => !refusedAddress(address, NONE))).toEqual([]);
    expect(admitted.filter((address) => refusedAddress(address, NONE))).toEqual([]);
  });

  it("an IPv4-mapped spelling of an address in an IPv4 range is refused as the IPv4 address", () => {
    const mapped = ["::ffff:100.64.0.1", "::ffff:6440:1", "::ffff:c612:1", "::ffff:e000:1"];
    expect(mapped.filter((address) => !refusedAddress(address, NONE))).toEqual([]);
    expect(refusedAddress("::ffff:cb00:7107", NONE)).toBe(false);
  });

  it("the documentation ranges and public addresses stay admitted", () => {
    const admitted = [
      "192.0.2.1",
      "198.51.100.1",
      "203.0.113.7",
      "2001:db8::1",
      "8.8.8.8",
      "1.1.1.1",
      "2606:4700:4700::1111",
    ];
    expect(admitted.filter((address) => refusedAddress(address, NONE))).toEqual([]);
  });
});

describe("refusedAddress — 64:ff9b::/96 is judged by the IPv4 address its last 32 bits embed", () => {
  it.each([
    ["10.0.0.1", "64:ff9b::a00:1"],
    ["10.0.0.1, written dotted", "64:ff9b::10.0.0.1"],
    ["127.0.0.1", "64:ff9b::7f00:1"],
    ["169.254.169.254", "64:ff9b::a9fe:a9fe"],
    ["0.0.0.0", "64:ff9b::"],
    ["100.64.0.1", "64:ff9b::6440:1"],
    ["224.0.0.1", "64:ff9b::e000:1"],
  ])("an embedded %s is refused (%s)", (_embedded, address) => {
    expect(refusedAddress(address, NONE)).toBe(true);
  });

  it.each([
    ["203.0.113.7", "64:ff9b::cb00:7107"],
    ["203.0.113.7, written dotted", "64:ff9b::203.0.113.7"],
    ["8.8.8.8", "64:ff9b::808:808"],
  ])("an embedded public %s stays admitted (%s)", (_embedded, address) => {
    expect(refusedAddress(address, NONE)).toBe(false);
  });

  it("an embedded address of the vault host's own is refused", () => {
    vi.mocked(networkInterfaces).mockReturnValue(interfaces("198.51.100.10"));

    expect(refusedAddress("64:ff9b::c633:640a", hostAddresses())).toBe(true);
    expect(refusedAddress("64:ff9b::c633:640b", hostAddresses())).toBe(false);
  });
});

describe("hostAddresses — the vault host's own interface addresses, read at each call", () => {
  it("an IPv4 and an IPv6 interface address are refused in any spelling, an IPv4-mapped one as the IPv4 address; their neighbours are not", () => {
    vi.mocked(networkInterfaces).mockReturnValue(interfaces("198.51.100.10", "2001:db8::10"));
    const own = hostAddresses();

    const refused = ["198.51.100.10", "::ffff:198.51.100.10", "::ffff:c633:640a", "2001:db8::10"];
    expect(refused.filter((address) => !refusedAddress(address, own))).toEqual([]);
    expect(refusedAddress("2001:0db8:0:0::0010", own)).toBe(true);
    expect(refusedAddress("198.51.100.11", own)).toBe(false);
    expect(refusedAddress("2001:db8::11", own)).toBe(false);
  });

  it("each call reads the table anew", () => {
    vi.mocked(networkInterfaces).mockReturnValue(interfaces("198.51.100.10"));
    const before = hostAddresses();
    vi.mocked(networkInterfaces).mockReturnValue(interfaces("198.51.100.20"));
    const after = hostAddresses();

    expect(refusedAddress("198.51.100.20", before)).toBe(false);
    expect(refusedAddress("198.51.100.20", after)).toBe(true);
  });
});
