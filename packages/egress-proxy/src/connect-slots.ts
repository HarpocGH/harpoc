/** A principal's place under a cap of open tunnels, held from the cap's check until its tunnel closes or the attempt ends. */
export interface ConnectSlot {
  /** Give the place back: once, however often it is called. */
  free(): void;
}

export interface ConnectSlots {
  /** A place under `cap` open tunnels for the principal keyed `principal`; `undefined` at the cap. */
  reserve(principal: string, cap: number): ConnectSlot | undefined;
}

/** One count of open tunnels per principal, in `held`, judged against the cap each reservation names; a principal whose last place is given back is forgotten. */
export function createConnectSlots(held: Map<string, number> = new Map()): ConnectSlots {
  return {
    reserve(principal, cap) {
      const count = held.get(principal) ?? 0;
      if (count >= cap) return undefined;
      held.set(principal, count + 1);
      let freed = false;
      return {
        free() {
          if (freed) return;
          freed = true;
          const left = (held.get(principal) ?? 1) - 1;
          if (left === 0) held.delete(principal);
          else held.set(principal, left);
        },
      };
    },
  };
}
