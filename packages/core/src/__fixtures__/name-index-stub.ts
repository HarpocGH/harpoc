import type * as KeyHierarchy from "../crypto/key-hierarchy.js";

let begun = 0;
let nextHold: { at: number; enter: () => void; gate: Promise<void> } | null = null;

/**
 * The hold on a name-index derivation (`computeNameHmac`: a create's duplicate check, a
 * handle's lookup) of a suite mocked with {@link nameIndexHeldStub}. `hold(nth)` catches the
 * nth derivation begun from now: `entered` settles once it has derived, its answer then waits
 * for `release`, which also disarms a hold never entered. `started()` counts every derivation
 * begun, so a call's count measured on a twin names its last wait.
 */
export const nameIndex = {
  hold(nth = 1): { entered: Promise<void>; release: () => void } {
    let enter: () => void = () => undefined;
    let open: () => void = () => undefined;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const gate = new Promise<void>((resolve) => (open = resolve));
    const hold = { at: begun + nth, enter, gate };
    nextHold = hold;
    return {
      entered,
      release: () => {
        if (nextHold === hold) nextHold = null;
        open();
      },
    };
  },
  started(): number {
    return begun;
  },
};

/**
 *   vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
 *     (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
 *   );
 */
export async function nameIndexHeldStub(
  importOriginal: () => Promise<unknown>,
): Promise<typeof KeyHierarchy> {
  const original = (await importOriginal()) as typeof KeyHierarchy;
  return {
    ...original,
    computeNameHmac: async (
      ...args: Parameters<typeof original.computeNameHmac>
    ): Promise<string> => {
      begun += 1;
      const held = nextHold !== null && nextHold.at === begun ? nextHold : null;
      if (held !== null) nextHold = null;
      const hmac = await original.computeNameHmac(...args);
      if (held !== null) {
        held.enter();
        await held.gate;
      }
      return hmac;
    },
  };
}
