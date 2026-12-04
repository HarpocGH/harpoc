import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { parseProxyTrustUidSpecs } from "./proxy-trust-uid-spec.js";

const KEYS = "(agent, uid, secrets)";
const REQUIRED = "(agent, uid and secrets are required)";
const PATTERN = "(letters, digits, _, - and the * wildcard)";
const NOT_A_UID = "is not a uid (a whole number from 1 to 4294967294)";

/** The daemon runs as 999, the kernel's overflow uid is 65534, `/etc/subuid` assigns two ranges. */
const HOST = {
  daemonUid: 999,
  overflowUid: 65534,
  subuidRanges: [
    { start: 100000, count: 65536 },
    { start: 300000, count: 1 },
  ],
};

const parseOne = (spec: string, host = HOST) => parseProxyTrustUidSpecs([spec], host);

async function refusal(specs: string[], host = HOST): Promise<string> {
  const err = await expectVaultError(
    () => parseProxyTrustUidSpecs(specs, host),
    ErrorCode.INVALID_INPUT,
  );
  return err.message;
}

describe("parseProxyTrustUidSpecs: one spec", () => {
  it("parses agent, uid and secrets, the patterns split on + in order", () => {
    expect(parseOne("agent=agent1,uid=1001,secrets=api-key+db-*")).toEqual([
      { agent: "agent1", uid: 1001, secrets: ["api-key", "db-*"] },
    ]);
  });

  it("takes the keys in any order and one pattern alone", () => {
    expect(parseOne("secrets=api-key,uid=1001,agent=agent1")).toEqual([
      { agent: "agent1", uid: 1001, secrets: ["api-key"] },
    ]);
  });

  it.each(["1", "4294967294"])("accepts the bound uid=%s", (uid) => {
    expect(parseOne(`agent=agent1,uid=${uid},secrets=api-key`)).toEqual([
      { agent: "agent1", uid: Number(uid), secrets: ["api-key"] },
    ]);
  });

  it.each([
    { label: "an empty spec", spec: "", message: '"" is not key=value' },
    {
      label: "an unknown key",
      spec: "agent=agent1,uid=1001,secrets=api-key,scope=use",
      message: `unknown key "scope" ${KEYS}`,
    },
    {
      label: "the trusted socket's spec without a uid",
      spec: "agent=agent1,secrets=api-key",
      message: `uid is missing ${REQUIRED}`,
    },
    { label: "an empty uid", spec: "agent=agent1,uid=,secrets=api-key", message: "uid is empty" },
    {
      label: "uid given twice",
      spec: "agent=agent1,uid=1001,uid=1002,secrets=api-key",
      message: "uid given twice",
    },
    {
      label: "an empty secrets (an empty pattern list names every secret)",
      spec: "agent=agent1,uid=1001,secrets=",
      message: "secrets is empty",
    },
    {
      label: "an empty pattern",
      spec: "agent=agent1,uid=1001,secrets=api-key+",
      message: `secrets: "" is not a secret name or pattern ${PATTERN}`,
    },
    {
      label: "an agent that is not an agent name",
      spec: "agent=agent 1,uid=1001,secrets=api-key",
      message: 'agent "agent 1" is not an agent name (letters, digits, _ and -; at most 255)',
    },
  ])("refuses $label INVALID_INPUT, naming the field", async ({ spec, message }) => {
    expect(await refusal([spec])).toBe(`--proxy-trust-uid: ${message}`);
  });

  it.each([
    { label: "a leading zero", uid: "007" },
    { label: "an exponent", uid: "1e3" },
    { label: "a sign", uid: "+5" },
    { label: "a negative number", uid: "-1" },
    { label: "a hex form", uid: "0x10" },
    { label: "a fraction", uid: "1.0" },
    { label: "a space (nothing is trimmed)", uid: " 5" },
    { label: "a name (node resolves none)", uid: "agent" },
    { label: "root's 0", uid: "0" },
    { label: "the kernel's (uid_t)-1", uid: "4294967295" },
    { label: "a number past every uid", uid: "99999999999999999999" },
  ])("refuses $label (uid=$uid) INVALID_INPUT: not a uid", async ({ uid }) => {
    expect(await refusal([`agent=agent1,uid=${uid},secrets=api-key`])).toBe(
      `--proxy-trust-uid: uid ${JSON.stringify(uid)} ${NOT_A_UID}`,
    );
  });

  it("refuses the daemon's own uid", async () => {
    expect(await refusal(["agent=agent1,uid=999,secrets=api-key"])).toBe(
      "--proxy-trust-uid: uid 999 is the daemon's own",
    );
  });

  it("refuses the kernel's overflow uid, the one the host names", async () => {
    expect(await refusal(["agent=agent1,uid=65534,secrets=api-key"])).toBe(
      "--proxy-trust-uid: uid 65534 is the kernel's overflow uid",
    );
    expect(
      await refusal(["agent=agent1,uid=65533,secrets=api-key"], { ...HOST, overflowUid: 65533 }),
    ).toBe("--proxy-trust-uid: uid 65533 is the kernel's overflow uid");
    expect(
      parseOne("agent=agent1,uid=65534,secrets=api-key", { ...HOST, overflowUid: 65533 }),
    ).toEqual([{ agent: "agent1", uid: 65534, secrets: ["api-key"] }]);
  });

  it.each([
    { label: "a range's first number", uid: 100000 },
    { label: "a range's last number", uid: 165535 },
    { label: "a range of one", uid: 300000 },
  ])("refuses $label ($uid): a subordinate uid of /etc/subuid", async ({ uid }) => {
    expect(await refusal([`agent=agent1,uid=${String(uid)},secrets=api-key`])).toBe(
      `--proxy-trust-uid: uid ${String(uid)} lies in a subordinate range of /etc/subuid`,
    );
  });

  it.each([
    { label: "one before a range", uid: 99999 },
    { label: "one past a range", uid: 165536 },
    { label: "one past a range of one", uid: 300001 },
  ])("serves $label ($uid)", ({ uid }) => {
    expect(parseOne(`agent=agent1,uid=${String(uid)},secrets=api-key`)).toEqual([
      { agent: "agent1", uid, secrets: ["api-key"] },
    ]);
  });

  it("serves a uid of a range where the host names none (no /etc/subuid)", () => {
    expect(
      parseOne("agent=agent1,uid=100000,secrets=api-key", { ...HOST, subuidRanges: [] }),
    ).toEqual([{ agent: "agent1", uid: 100000, secrets: ["api-key"] }]);
  });
});

describe("parseProxyTrustUidSpecs: every value", () => {
  it("parses every value, in order; no value, no spec", () => {
    expect(parseProxyTrustUidSpecs([], HOST)).toEqual([]);
    expect(
      parseProxyTrustUidSpecs(
        ["agent=agent2,uid=1002,secrets=db-*", "agent=agent1,uid=1001,secrets=api-key"],
        HOST,
      ),
    ).toEqual([
      { agent: "agent2", uid: 1002, secrets: ["db-*"] },
      { agent: "agent1", uid: 1001, secrets: ["api-key"] },
    ]);
  });

  it("refuses one uid named by two specs", async () => {
    expect(
      await refusal([
        "agent=agent1,uid=1001,secrets=api-key",
        "agent=agent2,uid=1001,secrets=db-*",
      ]),
    ).toBe("--proxy-trust-uid: uid 1001 is named by two specs (one agent per uid)");
  });

  it("refuses one agent named by two specs", async () => {
    expect(
      await refusal([
        "agent=agent1,uid=1001,secrets=api-key",
        "agent=agent1,uid=1002,secrets=db-*",
      ]),
    ).toBe('--proxy-trust-uid: agent "agent1" is named by two specs (one trusted uid per agent)');
  });

  it("refuses a malformed spec among valid ones", async () => {
    expect(
      await refusal(["agent=agent1,uid=1001,secrets=api-key", "agent=agent2,uid=999,secrets=db-*"]),
    ).toBe("--proxy-trust-uid: uid 999 is the daemon's own");
  });
});
