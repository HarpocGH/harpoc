import { cleanup, render, screen } from "@testing-library/preact";
import { afterEach, describe, expect, it } from "vitest";
import { MetaTable } from "./meta-table";

afterEach(cleanup);

function cellFor(key: string): string {
  const row = screen.getByText(key).closest("tr");
  if (row === null) throw new Error(`no row for ${key}`);
  return row.querySelector("td")?.textContent ?? "";
}

describe("MetaTable", () => {
  it("renders one row per defined entry", () => {
    render(<MetaTable label="Metadata" entries={{ handle: "secret://k", version: 3 }} />);
    expect(document.querySelectorAll("tbody tr").length).toBe(2);
    expect(cellFor("handle")).toBe("secret://k");
    expect(cellFor("version")).toBe("3");
  });

  it("names its table by the label it is given", () => {
    render(<MetaTable label="OAuth status" entries={{ provider: "github" }} />);
    const region = screen.getByRole("region", { name: "OAuth status" });
    expect(region.contains(screen.getByRole("table"))).toBe(true);
  });

  it("drops undefined entries but keeps null and false", () => {
    render(<MetaTable label="Metadata" entries={{ a: undefined, b: null, c: false }} />);
    expect(document.querySelectorAll("tbody tr").length).toBe(2);
    expect(cellFor("b")).toBe("null");
    expect(cellFor("c")).toBe("false");
  });

  it("serializes an object value rather than printing [object Object]", () => {
    render(<MetaTable label="Metadata" entries={{ policy: { scopes: ["read"] } }} />);
    expect(cellFor("policy")).toBe('{"scopes":["read"]}');
  });

  it.each(["created_at", "access_token_expires_at", "not_before", "not_after"])(
    "shows a number under %s as its time",
    (key) => {
      render(<MetaTable label="Metadata" entries={{ [key]: 1_700_000_000_000 }} />);
      expect(cellFor(key)).toBe("2023-11-14T22:13:20.000Z");
    },
  );

  it("shows a number under any other key as its number", () => {
    render(<MetaTable label="Metadata" entries={{ renew_before_days: 30, format: 7 }} />);
    expect(cellFor("renew_before_days")).toBe("30");
    expect(cellFor("format")).toBe("7");
  });

  it("keeps a null and a text under a time's key", () => {
    render(<MetaTable label="Metadata" entries={{ deactivated_at: null, rotated_at: "-" }} />);
    expect(cellFor("deactivated_at")).toBe("null");
    expect(cellFor("rotated_at")).toBe("-");
  });

  it("shows the empty state when nothing survives the filter", () => {
    render(<MetaTable label="Metadata" entries={{ a: undefined }} />);
    expect(screen.getByText("No data.")).toBeTruthy();
    expect(document.querySelector("table")).toBeNull();
  });
});
