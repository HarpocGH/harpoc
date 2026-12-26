import { Hono } from "hono";
import {
  AuditEventType,
  VaultError,
  attachCertificateRequestSchema,
  certificateImportSchema,
  generateCsrRequestSchema,
  isEncryptedPrivateKeyPem,
  ENCRYPTED_KEY_IMPORT_REFUSAL,
} from "@harpoc/shared";
import type { HarpocEnv } from "../types.js";
import { checkScope, buildHandle, parseHandleParam } from "../middleware/scope.js";
import { callerOf } from "../utils/caller.js";
import { readJsonBody } from "../utils/read-json-body.js";
import { schemaValidationError } from "../utils/schema-error.js";

export function createCertificateRoutes(): Hono<HarpocEnv> {
  const router = new Hono<HarpocEnv>();

  router.post("/import", async (c) => {
    checkScope(c, "create");
    const body = await readJsonBody(c);
    const parsed = certificateImportSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }
    checkScope(c, "create", parsed.data.project, parsed.data.name);
    if (isEncryptedPrivateKeyPem(parsed.data.private_key_pem)) {
      throw VaultError.encryptedKeyUnsupported(ENCRYPTED_KEY_IMPORT_REFUSAL);
    }
    const ref = await c.get("certManager").importCertificate(parsed.data.name, {
      privateKeyPem: parsed.data.private_key_pem,
      certificatePem: parsed.data.certificate_pem,
      chainPem: parsed.data.chain_pem,
      project: parsed.data.project,
      autoRenew: parsed.data.auto_renew,
      renewBeforeDays: parsed.data.renew_before_days,
      caller: callerOf(c),
    });
    return c.json({ data: { handle: ref.handle, secret_id: ref.secretId } }, 201);
  });

  router.post("/csr", async (c) => {
    checkScope(c, "create");
    const body = await readJsonBody(c);
    const parsed = generateCsrRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }
    checkScope(c, "create", parsed.data.project, parsed.data.name);
    const r = await c.get("certManager").generateCsr(parsed.data.name, {
      commonName: parsed.data.subject,
      sans: parsed.data.sans,
      algorithm: parsed.data.algorithm,
      modulusLength: parsed.data.bits,
      namedCurve: parsed.data.curve,
      parameterSet: parsed.data.parameter_set,
      project: parsed.data.project,
      caller: callerOf(c),
    });
    return c.json({ data: { handle: r.handle, csr_pem: r.csrPem } }, 201);
  });

  router.post("/:handle/renew", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);
    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(handle);
    const secretId = await engine.resolveSecretId(handle, callerOf(c), AuditEventType.CERT_RENEW);
    const status = await c.get("certManager").renewCertificate(secretId, {
      caller: callerOf(c),
      handle,
    });
    return c.json({ data: status });
  });

  router.get("/:handle/status", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "read", project, name);
    const engine = c.get("engine");
    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(handle);
    const secretId = await engine.resolveSecretId(handle, callerOf(c));
    const status = engine.getCertificateStatus(secretId, callerOf(c), handle);
    return c.json({ data: status });
  });

  router.post("/:handle/attach", async (c) => {
    const { project, name } = parseHandleParam(c.req.param("handle"));
    checkScope(c, "rotate", project, name);
    const engine = c.get("engine");
    const body = await readJsonBody(c);
    const parsed = attachCertificateRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw schemaValidationError(parsed.error);
    }
    const handle = buildHandle(c.req.param("handle"));
    c.get("limiter").checkSecret(handle);
    const secretId = await engine.resolveSecretId(handle, callerOf(c), AuditEventType.CERT_ISSUE);
    await engine.updateCertificate(
      secretId,
      parsed.data.certificate_pem,
      parsed.data.chain_pem,
      { renewed: false, handle },
      callerOf(c),
    );
    return c.json({ data: engine.getCertificateStatus(secretId, callerOf(c), handle) });
  });

  return router;
}
