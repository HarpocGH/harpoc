import type { NetworkInterfaceInfo } from "node:os";

/** An `os.networkInterfaces()` table that lists `addresses` on one interface. */
export function interfaceTable(...addresses: string[]): NodeJS.Dict<NetworkInterfaceInfo[]> {
  return {
    eth0: addresses.map((address): NetworkInterfaceInfo =>
      address.includes(":")
        ? {
            address,
            netmask: "ffff:ffff:ffff:ffff::",
            family: "IPv6",
            mac: "00:00:00:00:00:01",
            internal: false,
            cidr: `${address}/64`,
            scopeid: 0,
          }
        : {
            address,
            netmask: "255.255.255.0",
            family: "IPv4",
            mac: "00:00:00:00:00:01",
            internal: false,
            cidr: `${address}/24`,
          },
    ),
  };
}
