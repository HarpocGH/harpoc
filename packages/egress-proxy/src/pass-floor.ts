import { BlockList, isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { isPrivateIp } from "@harpoc/core";

function family(address: string): "ipv4" | "ipv6" {
  return isIP(address) === 4 ? "ipv4" : "ipv6";
}

function blockList(subnets: readonly (readonly [string, number])[]): BlockList {
  const list = new BlockList();
  for (const [network, prefix] of subnets) list.addSubnet(network, prefix, family(network));
  return list;
}

/**
 * The non-global ranges core's `isPrivateIp` leaves public: shared address
 * space, IETF protocol assignments, benchmarking, multicast and reserved; and
 * site-local, multicast, 6to4, IPv4-compatible, IPv4-translated, local-use
 * NAT64, Teredo, benchmarking, discard-only and SRv6 SIDs. `BlockList` judges
 * an IPv4-mapped spelling as the IPv4 address.
 */
const NON_GLOBAL = blockList([
  ["100.64.0.0", 10],
  ["192.0.0.0", 24],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
  ["fec0::", 10],
  ["ff00::", 8],
  ["2002::", 16],
  ["::", 96],
  ["::ffff:0:0:0", 96],
  ["64:ff9b:1::", 48],
  ["2001::", 32],
  ["2001:2::", 48],
  ["100::", 64],
  ["5f00::", 16],
]);

/** The well-known NAT64 prefix: a DNS64 network reaches an IPv4-only host there, at the address its last 32 bits embed. */
const NAT64 = blockList([["64:ff9b::", 96]]);

/** The last 32 bits of an IPv6 address as a dotted quad. */
function embeddedIpv4(address: string): string {
  const hextets = new URL(`https://[${address}]/`).hostname.slice(1, -1).split(":");
  const high = Number.parseInt(hextets.at(-2) || "0", 16);
  const low = Number.parseInt(hextets.at(-1) || "0", 16);
  return [high >> 8, high & 0xff, low >> 8, low & 0xff].join(".");
}

/** The vault host's own interface addresses, both families, as `os.networkInterfaces()` lists them now. */
export function hostAddresses(): BlockList {
  const own = new BlockList();
  for (const each of Object.values(networkInterfaces()).flat()) {
    if (each !== undefined) own.addAddress(each.address, family(each.address));
  }
  return own;
}

/**
 * Whether a blind tunnel refuses `address` beyond core's floor: one of the
 * vault host's own (`own`), one in a non-global range, or one in
 * `64:ff9b::/96` whose embedded IPv4 address the floor refuses — an embedded
 * public one stays admitted.
 */
export function refusedAddress(address: string, own: BlockList): boolean {
  const kind = family(address);
  if (own.check(address, kind) || NON_GLOBAL.check(address, kind)) return true;
  if (!NAT64.check(address, kind)) return false;
  const embedded = embeddedIpv4(address);
  return isPrivateIp(embedded) || refusedAddress(embedded, own);
}
