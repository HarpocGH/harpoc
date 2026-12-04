import type { ErrorHandler } from "hono";
import { ErrorCode, VaultError, retryAfterSeconds } from "@harpoc/shared";
import type { HarpocEnv } from "../types.js";

export const errorHandler: ErrorHandler<HarpocEnv> = (err, c) => {
  if (err instanceof VaultError) {
    // VAULT_LOCKED → 503 in REST API (service unavailable)
    const status = err.code === ErrorCode.VAULT_LOCKED ? 503 : err.statusCode;
    const body: Record<string, unknown> = { error: err.code, message: err.message };
    if (err.details) {
      body.details = err.details;
    }
    const retryAfter = status === 429 ? retryAfterSeconds(err) : undefined;
    if (retryAfter !== undefined) c.header("Retry-After", String(retryAfter));
    return c.json(body, status as 400);
  }

  return c.json({ error: ErrorCode.INTERNAL_ERROR, message: "Internal server error" }, 500);
};
