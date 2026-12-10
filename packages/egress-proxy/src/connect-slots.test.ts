import { describe, expect, it, vi } from "vitest";
import { createConnectSlots } from "./connect-slots.js";
import type { ConnectSlot } from "./connect-slots.js";

const PRINCIPAL = "agent:a";
const OTHER = "agent:b";
const CAP = 3;

/** `count` reservations for `principal` under `cap`, each a place or `undefined`. */
function reserveMany(
  slots: ReturnType<typeof createConnectSlots>,
  count: number,
  principal = PRINCIPAL,
  cap = CAP,
): (ConnectSlot | undefined)[] {
  return Array.from({ length: count }, () => slots.reserve(principal, cap));
}

describe("createConnectSlots — places under a cap of open tunnels per principal", () => {
  it("gives places up to the cap and undefined at it", () => {
    const slots = createConnectSlots();

    const places = reserveMany(slots, CAP + 1);

    expect(places.map((place) => place !== undefined)).toEqual([true, true, true, false]);
  });

  it("a place is given back once, however often free() is called: one place free again, not two", () => {
    const slots = createConnectSlots();
    const [first] = reserveMany(slots, CAP);

    first?.free();
    first?.free();
    first?.free();

    expect(reserveMany(slots, 2).map((place) => place !== undefined)).toEqual([true, false]);
  });

  it("counts principals apart: one at its cap leaves another its every place, and the cap each reservation names is its own", () => {
    const slots = createConnectSlots();
    reserveMany(slots, CAP);

    const other = reserveMany(slots, CAP + 1, OTHER);

    expect(other.map((place) => place !== undefined)).toEqual([true, true, true, false]);
    expect(slots.reserve(PRINCIPAL, CAP)).toBeUndefined();
    expect(slots.reserve(PRINCIPAL, CAP + 1)).toBeDefined();
  });

  it("holds no principal once its last place goes: the count's map is empty again", () => {
    const set = vi.spyOn(Map.prototype, "set");
    let held: Map<unknown, unknown>;
    let places: (ConnectSlot | undefined)[];
    try {
      const slots = createConnectSlots();
      places = reserveMany(slots, 2);
      const first = set.mock.calls.findIndex(([key]) => key === PRINCIPAL);
      held = set.mock.contexts[first] as Map<unknown, unknown>;
    } finally {
      set.mockRestore();
    }

    places[0]?.free();
    expect([...held.entries()]).toEqual([[PRINCIPAL, 1]]);
    places[1]?.free();
    expect(held.size).toBe(0);
  });
});
