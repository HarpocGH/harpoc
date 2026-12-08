import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { parseProxyPassConnectSpecs } from "./proxy-pass-connect-spec.js";

const KEYS = "(agent, hosts, tunnels, rate)";
const REQUIRED = "(agent and hosts are required)";
const NOT_AN_ENTRY =
  "is not a host entry (a name, an address, *.<suffix> or *, with an optional :<port>)";
const NOT_TUNNELS = "is not a number of tunnels (a whole number from 1 to 256)";
const NOT_A_RATE = "is not a rate (a whole number from 1 to 1200 a minute)";

async function refusal(specs: string[]): Promise<string> {
  const err = await expectVaultError(
    () => parseProxyPassConnectSpecs(specs),
    ErrorCode.INVALID_INPUT,
  );
  return err.message;
}

describe("parseProxyPassConnectSpecs", () => {
  it("parses agent and hosts, the entries split on + in order, each as the proxy's grammar spells it, the port 443 unless written", () => {
    expect(
      parseProxyPassConnectSpecs([
        "agent=agent1,hosts=API.Example.com+*.example.org:8443+*+[::1]:443+203.0.113.7:8080",
      ]),
    ).toEqual([
      {
        agent: "agent1",
        entries: [
          { host: "api.example.com", port: 443 },
          { host: "*.example.org", port: 8443 },
          { host: "*", port: 443 },
          { host: "[::1]", port: 443 },
          { host: "203.0.113.7", port: 8080 },
        ],
      },
    ]);
  });

  it("takes the keys in any order; every value in order; no value, no spec", () => {
    expect(parseProxyPassConnectSpecs([])).toEqual([]);
    expect(
      parseProxyPassConnectSpecs(["hosts=a.example,agent=agent2", "agent=agent1,hosts=*"]),
    ).toEqual([
      { agent: "agent2", entries: [{ host: "a.example", port: 443 }] },
      { agent: "agent1", entries: [{ host: "*", port: 443 }] },
    ]);
  });

  it.each([
    { label: "an empty spec", spec: "", message: '"" is not key=value' },
    {
      label: "the trusted socket's secrets key",
      spec: "agent=agent1,hosts=a.example,secrets=api-key",
      message: `unknown key "secrets" ${KEYS}`,
    },
    { label: "a missing hosts", spec: "agent=agent1", message: `hosts is missing ${REQUIRED}` },
    { label: "a missing agent", spec: "hosts=a.example", message: `agent is missing ${REQUIRED}` },
    { label: "an empty hosts", spec: "agent=agent1,hosts=", message: "hosts is empty" },
    {
      label: "hosts given twice",
      spec: "agent=agent1,hosts=a.example,hosts=b.example",
      message: "hosts given twice",
    },
    {
      label: "an agent that is not an agent name",
      spec: "agent=agent 1,hosts=a.example",
      message: 'agent "agent 1" is not an agent name (letters, digits, _ and -; at most 255)',
    },
  ])("refuses $label INVALID_INPUT, naming the field", async ({ spec, message }) => {
    expect(await refusal([spec])).toBe(`--proxy-pass-connect: ${message}`);
  });

  it.each([
    { label: "an empty entry between two", hosts: "a.example++b.example", entry: "" },
    { label: "an empty last entry", hosts: "a.example+", entry: "" },
    { label: "port 0", hosts: "a.example:0", entry: "a.example:0" },
    { label: "a port with a leading zero", hosts: "a.example:0443", entry: "a.example:0443" },
    { label: "a port past 65535", hosts: "a.example:65536", entry: "a.example:65536" },
    { label: "a port that is no number", hosts: "a.example:https", entry: "a.example:https" },
    { label: "a space", hosts: "a example", entry: "a example" },
    { label: "a path", hosts: "a.example/x", entry: "a.example/x" },
    { label: "a wildcard without a suffix", hosts: "*.", entry: "*." },
    { label: "a wildcard over an address", hosts: "*.127.0.0.1", entry: "*.127.0.0.1" },
    { label: "a wildcard inside a label", hosts: "*a.example", entry: "*a.example" },
    { label: "a bracket that holds no IPv6 address", hosts: "[zz]", entry: "[zz]" },
    { label: "an unbracketed IPv6 address", hosts: "::1", entry: "::1" },
  ])("refuses $label INVALID_INPUT, naming the entry", async ({ hosts, entry }) => {
    expect(await refusal([`agent=agent1,hosts=${hosts}`])).toBe(
      `--proxy-pass-connect: hosts: ${JSON.stringify(entry)} ${NOT_AN_ENTRY}`,
    );
  });

  it("parses tunnels and rate beside agent and hosts", () => {
    expect(parseProxyPassConnectSpecs(["agent=a,hosts=*,tunnels=128,rate=600"])).toStrictEqual([
      { agent: "a", entries: [{ host: "*", port: 443 }], tunnels: 128, rate: 600 },
    ]);
  });

  it("without the two keys neither field is set: the proxy's defaults hold", () => {
    expect(parseProxyPassConnectSpecs(["agent=a,hosts=*"])).toStrictEqual([
      { agent: "a", entries: [{ host: "*", port: 443 }] },
    ]);
  });

  it("takes each bound itself: tunnels 1 and 256, rate 1 and 1200", () => {
    expect(
      parseProxyPassConnectSpecs([
        "agent=a,hosts=*,tunnels=256,rate=1200",
        "agent=b,hosts=*,tunnels=1,rate=1",
      ]),
    ).toStrictEqual([
      { agent: "a", entries: [{ host: "*", port: 443 }], tunnels: 256, rate: 1200 },
      { agent: "b", entries: [{ host: "*", port: 443 }], tunnels: 1, rate: 1 },
    ]);
  });

  it.each([
    { label: "tunnels 0", part: "tunnels=0", message: `tunnels "0" ${NOT_TUNNELS}` },
    { label: "tunnels 257", part: "tunnels=257", message: `tunnels "257" ${NOT_TUNNELS}` },
    {
      label: "tunnels with a leading zero",
      part: "tunnels=064",
      message: `tunnels "064" ${NOT_TUNNELS}`,
    },
    {
      label: "tunnels in exponent form",
      part: "tunnels=1e2",
      message: `tunnels "1e2" ${NOT_TUNNELS}`,
    },
    { label: "tunnels after a space", part: "tunnels= 8", message: `tunnels " 8" ${NOT_TUNNELS}` },
    { label: "rate 0", part: "rate=0", message: `rate "0" ${NOT_A_RATE}` },
    { label: "rate 1201", part: "rate=1201", message: `rate "1201" ${NOT_A_RATE}` },
    { label: "an empty tunnels", part: "tunnels=", message: "tunnels is empty" },
    { label: "tunnels given twice", part: "tunnels=8,tunnels=9", message: "tunnels given twice" },
  ])(
    "refuses $label INVALID_INPUT in the spec's words, never clamped",
    async ({ part, message }) => {
      expect(await refusal([`agent=a,hosts=*,${part}`])).toBe(`--proxy-pass-connect: ${message}`);
    },
  );

  it("refuses one agent named by two specs", async () => {
    expect(await refusal(["agent=agent1,hosts=a.example", "agent=agent1,hosts=b.example"])).toBe(
      '--proxy-pass-connect: agent "agent1" is named by two specs (one host list per agent)',
    );
  });

  it("refuses a malformed spec among valid ones", async () => {
    expect(await refusal(["agent=agent1,hosts=a.example", "agent=agent2,hosts=b.example:0"])).toBe(
      `--proxy-pass-connect: hosts: "b.example:0" ${NOT_AN_ENTRY}`,
    );
  });
});
