import { generateKeyPairSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { vi } from "vitest";
import type { MockInstance } from "vitest";

/**
 * A calling-through spy on the details of every key object, public or private; the caller restores
 * it. The count tells on every Node what ends the process on the floor.
 */
export function watchKeyDetails(): MockInstance<() => KeyObject["asymmetricKeyDetails"]> {
  const own = Object.getPrototypeOf(generateKeyPairSync("ed25519").publicKey) as object;
  return vi.spyOn(Object.getPrototypeOf(own) as KeyObject, "asymmetricKeyDetails", "get");
}
