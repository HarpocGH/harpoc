import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const EXPORTED_NAMES = [
  "AuditChainReport",
  "CertificateRef",
  "CreateSecretInput",
  "DirectClient",
  "DirectClientOptions",
  "ExpiringReport",
  "GeneratedCsrRef",
  "GrantPolicyInput",
  "HealthResponse",
  "ListTokensOptions",
  "RegisterAgentInput",
  "RestClient",
  "RestClientOptions",
  "SetAgentPermissionsInput",
  "UpdateAgentInput",
  "VaultClient",
];

describe("the SDK's export surface", () => {
  it("the SDK exports its two clients and nothing of the error text", async () => {
    expect(Object.keys(await import("./index.js")).sort()).toEqual(["DirectClient", "RestClient"]);
  });

  it("index.ts exports its two clients and their types by name and nothing else: a type-only re-export fails it", () => {
    const source = readFileSync(fileURLToPath(new URL("./index.ts", import.meta.url)), "utf8");
    const unmatched: string[] = [];
    const names: string[] = [];
    for (const statement of source.split(";").map((part) => part.trim())) {
      if (statement === "") continue;
      const match = /^export (type )?\{([^}]*)\} from "[^"]+"$/.exec(statement);
      if (match === null) {
        unmatched.push(statement);
        continue;
      }
      for (const entry of (match[2] as string).split(",").map((part) => part.trim())) {
        if (entry === "") continue;
        names.push(entry.replace(/^type /, "").replace(/^.*\sas\s+/, ""));
      }
    }
    expect(unmatched).toEqual([]);
    expect(names.sort()).toEqual(EXPORTED_NAMES);
  });
});
