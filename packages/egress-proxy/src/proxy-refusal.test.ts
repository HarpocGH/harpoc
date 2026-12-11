import { describe, expect, it } from "vitest";
import { proxySocketCaller } from "@harpoc/shared";
import type { CallerContext } from "@harpoc/shared";
import { reportedCaller } from "./proxy-refusal.js";

describe("reportedCaller", () => {
  it("reads tokenless once: a caller whose tokenless answers false, then true, is reported with tokenless false and no way", () => {
    const caller: CallerContext = { ...proxySocketCaller("agent1", ["gh"], "socket") };
    let reads = 0;
    Object.defineProperty(caller, "tokenless", {
      get: () => {
        reads += 1;
        return reads > 1;
      },
    });

    expect(reportedCaller(caller)).toStrictEqual({ principal: "agent1", tokenless: false });
  });
});
