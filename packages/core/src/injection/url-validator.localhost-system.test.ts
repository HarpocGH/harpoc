import { promises as dns } from "node:dns";
import { release } from "node:os";
import { describe, expect, it } from "vitest";
import { isLoopbackAddress } from "@harpoc/shared";
import { tierRequired } from "./__fixtures__/platform-tier.js";
import { loopbackBindAddress, validateHostPort, validateUrl } from "./url-validator.js";

describe.runIf(tierRequired("system-localhost"))(
  "the system's own answer for the name localhost, nothing stubbed (only where HARPOC_REQUIRE_PLATFORM_TESTS names system-localhost, as ci.yml's macOS and Linux legs do: a host whose hosts file answers the name off loopback is refused by the rule and would redden the row)",
  () => {
    it("every answer is loopback, and the URL check, the host check and the bind each take the name with those answers", async () => {
      const answers = (await dns.lookup("localhost", { all: true })).map(({ address }) => address);
      console.log(`[system-localhost] ${process.platform} ${release()}: ${answers.join(" ")}`);
      expect(answers).not.toEqual([]);
      expect(answers.filter((address) => !isLoopbackAddress(address))).toEqual([]);
      expect((await validateUrl("http://localhost:8080/")).resolvedAddresses).toEqual(answers);
      expect((await validateHostPort("localhost", 5432)).resolvedAddresses).toEqual(answers);
      expect(await loopbackBindAddress("localhost")).toEqual({ ok: true, address: answers[0] });
    });
  },
);
