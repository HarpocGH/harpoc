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

describe("the layout of a wide table", () => {
  it("the stylesheet scrolls a table's wrapper sideways and nothing else", () => {
    const scroller = /^\.table-scroll \{(?<body>[^}]*)\}/m.exec(CSS)?.groups?.["body"];
    expect(scroller).toMatch(/overflow-x: auto;/);
    expect(CSS.match(/(?<![\w-])overflow(?:-[xy])?:/g)).toHaveLength(1);
  });

  it("the stylesheet lets main.content be narrower than a table beside the navigation's column", () => {
    const main = /^main\.content \{(?<body>[^}]*)\}/m.exec(CSS)?.groups?.["body"];
    expect(main).toMatch(/min-width: 0;/);
  });
});
