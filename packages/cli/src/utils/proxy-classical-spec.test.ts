import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { parseProxyClassicalSpecs } from "./proxy-classical-spec.js";

describe("parseProxyClassicalSpecs", () => {
  it("parses every value to its agent, in order; no value, no agent", () => {
    expect(parseProxyClassicalSpecs([])).toEqual([]);
    expect(parseProxyClassicalSpecs(["agent=bob", "agent=alice", "agent=Bob"])).toEqual([
      "bob",
      "alice",
      "Bob",
    ]);
  });

  it.each([
    { label: "an empty value", spec: "", message: '"" is not key=value' },
    { label: "a name without its key", spec: "bob", message: '"bob" is not key=value' },
    { label: "an empty agent", spec: "agent=", message: "agent is empty" },
    {
      label: "secrets=x: the patterns are the token's or the trusted socket's, no key of this spec",
      spec: "secrets=x",
      message: 'unknown key "secrets" (agent)',
    },
    {
      label: "a second key beside the agent",
      spec: "agent=bob,secrets=x",
      message: 'unknown key "secrets" (agent)',
    },
    { label: "agent given twice", spec: "agent=bob,agent=alice", message: "agent given twice" },
    {
      label: "a value that is no agent name",
      spec: "agent=bob+alice",
      message: 'agent "bob+alice" is not an agent name (letters, digits, _ and -; at most 255)',
    },
  ])("refuses $label INVALID_INPUT, naming the field", async ({ spec, message }) => {
    const err = await expectVaultError(
      () => parseProxyClassicalSpecs(["agent=carol", spec]),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(`--proxy-classical: ${message}`);
  });

  it("refuses two specs for one agent", async () => {
    const err = await expectVaultError(
      () => parseProxyClassicalSpecs(["agent=bob", "agent=alice", "agent=bob"]),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe(
      '--proxy-classical: agent "bob" is named by two specs (one spec per agent)',
    );
  });
});
