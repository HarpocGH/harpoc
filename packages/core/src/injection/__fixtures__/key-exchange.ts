import type { HttpResult } from "@harpoc/shared";
import type { AuditLogger } from "../../audit/audit-logger.js";
import { HttpInjector } from "../http-injector.js";
import type { HttpInjectorRequest } from "../http-injector.js";

/** For a row that is not about the key exchange; one that is says the member itself. */
export const NOT_REQUIRED = { pqKeyExchange: false };

type BehindTheRequest =
  Parameters<HttpInjector["executeWithSecret"]> extends [HttpInjectorRequest, ...infer Rest]
    ? Rest
    : never;

/** An `HttpInjector` for such rows, whose requests leave the member out. */
export function httpInjector(auditLogger: AuditLogger | null): {
  executeWithSecret(
    request: Omit<HttpInjectorRequest, "pqKeyExchange">,
    ...rest: BehindTheRequest
  ): Promise<HttpResult>;
} {
  const injector = new HttpInjector(auditLogger);
  return {
    executeWithSecret: (request, ...rest) =>
      injector.executeWithSecret({ ...NOT_REQUIRED, ...request }, ...rest),
  };
}
