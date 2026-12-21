import type { CallerContext } from "@harpoc/shared";

/** A token's caller of the egress proxy: an agent `id`, interface `proxy`, from loopback. */
export function proxyCaller(id: string): CallerContext {
  return {
    principal_type: "agent",
    principal_id: id,
    interface: "proxy",
    remote_address: "127.0.0.1",
  };
}

/** A copy of `base` whose `field` is a getter that throws. */
export function throwingField<T extends object>(base: T, field: string): T {
  return Object.defineProperty({ ...base }, field, {
    enumerable: true,
    get: () => {
      throw new Error(`the ${field} getter failed`);
    },
  });
}
