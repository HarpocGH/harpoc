import type { InjectionPolicy } from "@harpoc/shared";
import { renderPolicySchema, VaultError } from "@harpoc/shared";

const RENDER_UNREADABLE =
  "the server's answer holds no render policy this client reads; the server may be of another version";

export function readablePolicy(answer: unknown): InjectionPolicy {
  if (
    typeof answer === "object" &&
    answer !== null &&
    renderPolicySchema.safeParse((answer as { render?: unknown }).render).success
  ) {
    return answer as InjectionPolicy;
  }
  throw VaultError.internalError(RENDER_UNREADABLE);
}
