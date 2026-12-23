import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// jsdom lays nothing out, so the rule is pinned on the stylesheet's source.
const SRC = dirname(fileURLToPath(import.meta.url));
const CSS = readFileSync(join(SRC, "styles", "app.css"), "utf-8").replace(/\/\*[\s\S]*?\*\//g, "");

describe("the layout at 800 px and below", () => {
  it("the stylesheet declares nav.rail a row with flex-wrap: wrap", () => {
    const narrow = /@media \(max-width: 800px\) \{\n(?<rules>[\s\S]*?)\n\}/.exec(CSS)?.groups;
    const rail = /nav\.rail \{(?<body>[^}]*)\}/.exec(narrow?.["rules"] ?? "")?.groups?.["body"];
    expect(rail).toMatch(/flex-direction: row;/);
    expect(rail).toMatch(/flex-wrap: wrap;/);
  });
});
