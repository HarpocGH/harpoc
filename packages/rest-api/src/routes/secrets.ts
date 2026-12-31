import { Hono } from "hono";
import { VaultError } from "@harpoc/shared";
import {
  connectionConfigSchema,
  createSecretInputSchema,
  matchesSecretNameScope,
  mcpServerConfigSchema,
  rotateSecretInputSchema,
  setInjectionPolicyRequestSchema,
  useSecretBodySchema,
} from "@harpoc/shared";
import { InjectionGuard, ownBytes, sanitizeUseSecretResult, wipeBuffer } from "@harpoc/core";
import type { HarpocEnv } from "../types.js";
import {
  checkScope,
  buildHandle,
  parseHandleParam,
  recordScopeRefusal,
} from "../middleware/scope.js";
import { callerOf } from "../utils/caller.js";
import { readJsonBody } from "../utils/read-json-body.js";
import { schemaValidationError } from "../utils/schema-error.js";

export function createSecretRoutes(): Hono<HarpocEnv> {
  const router = new Hono<HarpocEnv>();
  const injectionGuard = new InjectionGuard();

  // List secrets
  router.get("/", (c) => {
    const token = c.get("token");
    checkScope(c, "list");

    const engine = c.get("engine");
    // `?project=` arrives as the empty string, which is falsy but NOT nullish:
    // it slipped past the cross-project check below and then survived `??`, so a
    // project-scoped token enumerated the whole vault. Absent and empty are
    // the same request.
    const project = c.req.query("project") || undefined;

    // If token is project-scoped, enforce it
    if (token.project && project && project !== token.project) {
      recordScopeRefusal(c, "project");
      throw VaultError.accessDenied(`Token is scoped to project: ${token.project}`);
    }
    const effectiveProject = project ?? token.project;

    let secrets = engine.listSecrets(effectiveProject, callerOf(c));

    // If token is secret-name-scoped, filter results (name patterns, thesis §4.7)
    if (token.secrets?.length) {
      secrets = secrets.filter((s) => matchesSecretNameScope(s.name, token.secrets));
    }

    return c.json({ data: secrets });
  });

  // Create secret
  router.post("/", async (c) => {
    checkScope(c, "create");

    const engine = c.get("engine");
    const body = await readJsonBody(c);

    const parsed = createSecretInputSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }

    checkScope(c, "create", parsed.data.project, parsed.data.name);

    const value = parsed.data.value ? ownBytes(parsed.data.value, "base64") : undefined;
    try {
      const result = await engine.createSecret(
        {
          name: parsed.data.name,
          type: parsed.data.type,
          project: parsed.data.project,
          value,
          expiresAt: parsed.data.expires_at,
        },
        callerOf(c),
      );

      return c.json({ data: result }, 201);
    } finally {
      if (value !== undefined) wipeBuffer(value);
    }
  });

  // Get secret info
  router.get("/:handle", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "read", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    // Keyed on the handle, not a resolved id: resolving before the audited
    // engine path let an unknown-handle probe leave no row.
    c.get("limiter").checkSecret(handle);
    const info = await engine.getSecretInfo(handle, callerOf(c));

    return c.json({ data: info });
  });

  // Get secret value (base64-encoded)
  router.get("/:handle/value", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "read", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(handle);
    const value = await engine.getSecretValue(handle, callerOf(c));
    try {
      return c.json({
        data: {
          value: Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("base64"),
        },
      });
    } finally {
      wipeBuffer(value);
    }
  });

  // Revoke secret
  router.delete("/:handle", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "revoke", project, name);

    const confirm = c.req.query("confirm");
    if (confirm !== "true") {
      throw VaultError.invalidInput("Query parameter confirm=true is required");
    }

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(handle);
    const { classicalRevoked } = await engine.revokeSecret(handle, callerOf(c));

    return c.json({
      data: { revoked: true, ...(classicalRevoked ? { classical_revoked: true } : {}) },
    });
  });

  // Rotate secret
  router.post("/:handle/rotate", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);

    const engine = c.get("engine");
    const body = await readJsonBody(c);

    // Validated, not merely truthy: Buffer.from(x, "base64") drops invalid
    // characters silently, so a malformed value rotated the credential to
    // garbage — irreversibly — and the route answered 200.
    const parsedBody = rotateSecretInputSchema.safeParse(body);
    if (!parsedBody.success) {
      throw schemaValidationError(parsedBody.error);
    }

    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(handle);
    const newValue = ownBytes(parsedBody.data.value, "base64");
    try {
      await engine.rotateSecret(handle, newValue, callerOf(c));
    } finally {
      wipeBuffer(newValue);
    }

    return c.json({ data: { rotated: true } });
  });

  // Use secret (request- or process-mediated injection)
  router.post("/:handle/use", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "use", project, name);

    const engine = c.get("engine");
    const body = await readJsonBody(c);

    const parsed = useSecretBodySchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }

    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(`use:${handle}`, true);
    const result = await engine.useSecret(handle, parsed.data.action, callerOf(c));

    // Sanitize response to prevent credential leakage (parity across interfaces)
    sanitizeUseSecretResult(result, injectionGuard);

    return c.json({ data: result });
  });

  // Get injection policy (URL + command allowlists)
  router.get("/:handle/injection-policy", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "read", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    const policy = await engine.getInjectionPolicy(handle, callerOf(c));
    return c.json({ data: policy });
  });

  // Set injection policy — the widening half of a secret's configuration, so
  // it takes `admin` at the interface and per secret; the endpoint pins
  // (mcp-server, connection-config) stay `rotate`.
  router.put("/:handle/injection-policy", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "admin", project, name);

    const engine = c.get("engine");
    const body = await readJsonBody(c);
    const parsed = setInjectionPolicyRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }

    const handle = buildHandle(c.req.param("handle"));
    const { acknowledge_interpreters, ...policy } = parsed.data;
    await engine.setInjectionPolicy(handle, policy, { acknowledge_interpreters }, callerOf(c));
    return c.json({ data: { updated: true } });
  });

  // Get downstream MCP server config
  router.get("/:handle/mcp-server", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "read", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    const config = await engine.getMcpServerConfig(handle, callerOf(c));
    return c.json({ data: config ?? null });
  });

  // Set downstream MCP server config (trusted administrative operation)
  router.put("/:handle/mcp-server", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);

    const engine = c.get("engine");
    const body = await readJsonBody(c);
    const parsed = mcpServerConfigSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }

    const handle = buildHandle(c.req.param("handle"));
    await engine.setMcpServerConfig(handle, parsed.data, callerOf(c));
    return c.json({ data: { updated: true } });
  });

  // Delete downstream MCP server config
  router.delete("/:handle/mcp-server", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    const deleted = await engine.deleteMcpServerConfig(handle, callerOf(c));
    return c.json({ data: { deleted } });
  });

  // Get endpoint-authentication config (database TLS, SSH host keys, mail TLS, the Git-HTTPS and HTTP CA pins)
  router.get("/:handle/connection-config", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "read", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    const config = await engine.getConnectionConfig(handle, callerOf(c));
    return c.json({ data: config ?? null });
  });

  // Set endpoint-authentication config (trusted administrative operation)
  router.put("/:handle/connection-config", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);

    const engine = c.get("engine");
    const body = await readJsonBody(c);
    const parsed = connectionConfigSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }

    const handle = buildHandle(c.req.param("handle"));
    await engine.setConnectionConfig(handle, parsed.data, callerOf(c));
    return c.json({ data: { updated: true } });
  });

  // Delete endpoint-authentication config
  router.delete("/:handle/connection-config", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);

    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    const deleted = await engine.deleteConnectionConfig(handle, callerOf(c));
    return c.json({ data: { deleted } });
  });

  return router;
}
