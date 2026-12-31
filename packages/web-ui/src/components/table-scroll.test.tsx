import { cleanup, render, screen } from "@testing-library/preact";
import { afterEach, describe, expect, it } from "vitest";
import { TableScroll } from "./table-scroll";

afterEach(cleanup);

describe("TableScroll", () => {
  it("is a region that carries its label, takes the keyboard's focus and holds the table", () => {
    render(
      <TableScroll label="Issued tokens">
        <table />
      </TableScroll>,
    );
    const region = screen.getByRole("region", { name: "Issued tokens" });
    region.focus();
    expect(document.activeElement).toBe(region);
    expect(region.tabIndex).toBe(0);
    expect(region.className).toBe("table-scroll");
    expect(region.contains(screen.getByRole("table"))).toBe(true);
  });
});
