import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { MockInstance } from "vitest";
import type { Hono } from "hono";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { allZero, copiesOf } from "@harpoc/test-utils";
import type { HarpocEnv } from "../types.js";
import {
  AUTH,
  EXPECTED_CALLER,
  MOCK_TOKEN,
  NON_OBJECT_BODIES,
  buildSecretsApp,
  createMockEngine,
} from "./__fixtures__/secrets-app.js";

type ListBody = { data: [{ name: string }] };

const VALUE_TEXT = "zq-rest-value-route";
const VALUE_BASE64 = Buffer.from(VALUE_TEXT).toString("base64");
const realFrom = Buffer.from.bind(Buffer) as unknown as (...args: unknown[]) => Buffer;
const CREATED = { handle: "secret://new-key", status: "created", message: "Secret created" };

let app: Hono<HarpocEnv>;
let engine: ReturnType<typeof createMockEngine>;

beforeEach(() => {
  engine = createMockEngine();
  app = buildSecretsApp(engine);
});

describe("secret routes", () => {
  describe("GET /api/v1/secrets", () => {
    it("lists secrets", async () => {
      const res = await app.request("/api/v1/secrets", { headers: AUTH });
      expect(res.status).toBe(200);
      const body = (await res.json()) as ListBody;
      expect(body.data).toHaveLength(1);
      expect(body.data[0].name).toBe("test-key");
      expect(engine.verifyToken).toHaveBeenCalledTimes(1);
    });

    it("passes project query param to engine", async () => {
      await app.request("/api/v1/secrets?project=myproj", { headers: AUTH });
      expect(engine.listSecrets).toHaveBeenCalledWith("myproj", expect.anything());
    });

    // Enumeration is engine-gated by the `list` permission, so the route
    // must hand over the caller — without it a policy-gated secret's metadata
    // row stays enumerable to any list-scoped token.
    it("passes the token-derived caller to listSecrets", async () => {
      await app.request("/api/v1/secrets", { headers: AUTH });
      expect(engine.listSecrets).toHaveBeenCalledWith(undefined, EXPECTED_CALLER);
    });

    it("rejects without auth", async () => {
      const res = await app.request("/api/v1/secrets");
      expect(res.status).toBe(401);
      expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.INVALID_TOKEN);
    });

    it("rejects if token lacks list scope", async () => {
      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read"] });
      const res = await app.request("/api/v1/secrets", { headers: AUTH });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    });
  });

  describe("token secret-name patterns (thesis §4.7)", () => {
    it("filters the list by * patterns", async () => {
      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, secrets: ["test-*"] });
      const res = await app.request("/api/v1/secrets", { headers: AUTH });
      const body = (await res.json()) as ListBody;
      expect(body.data).toHaveLength(1);

      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, secrets: ["db-*"] });
      const res2 = await app.request("/api/v1/secrets", { headers: AUTH });
      const body2 = (await res2.json()) as ListBody;
      expect(body2.data).toHaveLength(0);
    });

    it("enforces patterns on individual secret access", async () => {
      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, secrets: ["db-*"] });
      const denied = await app.request("/api/v1/secrets/test-key", { headers: AUTH });
      expect(denied.status).toBe(403);
      expect(((await denied.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);

      const allowed = await app.request("/api/v1/secrets/db-prod", { headers: AUTH });
      expect(allowed.status).toBe(200);
    });

    it("keeps exact-name scoping intact", async () => {
      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, secrets: ["test-key"] });
      const allowed = await app.request("/api/v1/secrets/test-key", { headers: AUTH });
      expect(allowed.status).toBe(200);

      const denied = await app.request("/api/v1/secrets/test-key-2", { headers: AUTH });
      expect(denied.status).toBe(403);
      expect(((await denied.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    });
  });

  describe("POST /api/v1/secrets", () => {
    it("creates a secret", async () => {
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ name: "new-key", type: "api_key" }),
      });
      expect(res.status).toBe(201);
      const body = (await res.json()) as { data: { handle: string } };
      expect(body.data.handle).toBe("secret://new-key");
    });

    it("creates a secret with base64 value", async () => {
      const value = Buffer.from("my-secret-value").toString("base64");
      let handed: unknown;
      let atCall: string | undefined;
      engine.createSecret.mockImplementation(async (input: { value?: Uint8Array }) => {
        handed = input.value;
        atCall = Buffer.from(input.value as Uint8Array).toString();
        return CREATED;
      });
      await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ name: "new-key", type: "api_key", value }),
      });

      expect(handed).toBeInstanceOf(Uint8Array);
      expect(atCall).toBe("my-secret-value");
    });

    it("an empty create value still means no value: the engine receives none", async () => {
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ name: "new-key", type: "api_key", value: "" }),
      });
      expect(res.status).toBe(201);
      const call = engine.createSecret.mock.calls[0] as [{ value?: Uint8Array }];
      expect(call[0].value).toBeUndefined();
    });

    it("rejects if token lacks create scope", async () => {
      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read"] });
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ name: "new-key", type: "api_key" }),
      });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    });

    it("a bodyless POST is a descriptive 400, not a generic 500", async () => {
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error: string; message: string };
      expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
      expect(body.message).toBe("Request body must be valid JSON");
      expect(engine.createSecret).toHaveBeenCalledTimes(0);
    });
  });

  describe("GET /api/v1/secrets/:handle", () => {
    it("returns secret info", async () => {
      const res = await app.request("/api/v1/secrets/test-key", { headers: AUTH });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { data: { name: string } };
      expect(body.data.name).toBe("test-key");
      expect(engine.getSecretInfo).toHaveBeenCalledWith("secret://test-key", EXPECTED_CALLER);
    });

    it("returns 404 for unknown secret", async () => {
      engine.getSecretInfo.mockRejectedValue(VaultError.secretNotFound("unknown"));
      const res = await app.request("/api/v1/secrets/unknown", { headers: AUTH });
      expect(res.status).toBe(404);
    });
  });

  describe("GET /api/v1/secrets/:handle/value", () => {
    let from: MockInstance<typeof Buffer.from>;

    beforeEach(() => {
      from = vi.spyOn(Buffer, "from");
    });

    afterEach(() => {
      from.mockRestore();
    });

    it("returns secret value as base64", async () => {
      const res = await app.request("/api/v1/secrets/test-key/value", { headers: AUTH });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { data: { value: string } };
      expect(body.data.value).toBe(Buffer.from("Hello").toString("base64"));
    });

    it("encodes the value through a view of it, no copy made, and zeroes it once answered", async () => {
      const value = new TextEncoder().encode(VALUE_TEXT);
      engine.getSecretValue.mockResolvedValue(value);

      const res = await app.request("/api/v1/secrets/test-key/value", { headers: AUTH });
      const body = (await res.json()) as { data: { value: string } };

      expect(res.status).toBe(200);
      expect(body.data.value === VALUE_BASE64).toBe(true);
      expect(copiesOf(from, value).length).toBe(0);
      expect(allZero(value)).toBe(true);
    });

    it("encodes a value that is a view into a larger buffer: its own bytes alone, the bytes around it neither answered nor zeroed", async () => {
      const bytes = new TextEncoder().encode(VALUE_TEXT);
      const outer = new Uint8Array(bytes.length + 32).fill(0x41);
      outer.set(bytes, 16);
      const value = outer.subarray(16, 16 + bytes.length);
      engine.getSecretValue.mockResolvedValue(value);

      const res = await app.request("/api/v1/secrets/test-key/value", { headers: AUTH });
      const body = (await res.json()) as { data: { value: string } };

      expect(res.status).toBe(200);
      expect(body.data.value === VALUE_BASE64).toBe(true);
      expect(allZero(value)).toBe(true);
      const around = [...outer.subarray(0, 16), ...outer.subarray(16 + bytes.length)];
      expect(around.length === 32 && around.every((byte) => byte === 0x41)).toBe(true);
    });

    it("zeroes the value where the encode throws after the engine answered", async () => {
      const value = new TextEncoder().encode(VALUE_TEXT);
      engine.getSecretValue.mockResolvedValue(value);
      from.mockImplementation(((...args: unknown[]) => {
        if (args[0] === value || args[0] === value.buffer) throw new Error("the encode failed");
        return realFrom(...args);
      }) as typeof Buffer.from);

      const res = await app.request("/api/v1/secrets/test-key/value", { headers: AUTH });

      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({
        error: ErrorCode.INTERNAL_ERROR,
        message: "Internal server error",
      });
      expect(allZero(value)).toBe(true);
    });
  });

  describe("DELETE /api/v1/secrets/:handle", () => {
    it("revokes secret with confirm=true", async () => {
      const res = await app.request("/api/v1/secrets/test-key?confirm=true", {
        method: "DELETE",
        headers: AUTH,
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ data: { revoked: true } });
      expect(engine.revokeSecret).toHaveBeenCalledWith("secret://test-key", EXPECTED_CALLER);
    });

    it("says classical_revoked: true where the engine answers that the classical CA went with the secret", async () => {
      engine.revokeSecret.mockResolvedValue({ classicalRevoked: true });

      const res = await app.request("/api/v1/secrets/harpoc-ca?confirm=true", {
        method: "DELETE",
        headers: AUTH,
      });

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ data: { revoked: true, classical_revoked: true } });
    });

    it("rejects without confirm=true", async () => {
      const res = await app.request("/api/v1/secrets/test-key", {
        method: "DELETE",
        headers: AUTH,
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error: string };
      expect(body.error).toBe(ErrorCode.INVALID_INPUT);
    });

    it("rejects if token lacks revoke scope", async () => {
      engine.verifyToken.mockReturnValue({ ...MOCK_TOKEN, scope: ["read"] });
      const res = await app.request("/api/v1/secrets/test-key?confirm=true", {
        method: "DELETE",
        headers: AUTH,
      });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.ACCESS_DENIED);
    });
  });

  describe("POST /api/v1/secrets/:handle/rotate", () => {
    it("rotates a secret", async () => {
      const value = Buffer.from("new-value").toString("base64");
      let atCall: string | undefined;
      engine.rotateSecret.mockImplementation(async (_handle: string, newValue: Uint8Array) => {
        atCall = Buffer.from(newValue).toString();
      });
      const res = await app.request("/api/v1/secrets/test-key/rotate", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ value }),
      });
      expect(res.status).toBe(200);
      expect(engine.rotateSecret).toHaveBeenCalled();

      const call = engine.rotateSecret.mock.calls[0] as [string, Uint8Array];
      expect(call[0]).toBe("secret://test-key");
      expect(atCall).toBe("new-value");
    });

    it("rejects without value", async () => {
      const res = await app.request("/api/v1/secrets/test-key/rotate", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({}),
      });
      expect(res.status).toBe(400);
    });

    // `Buffer.from(x, "base64")` discards invalid characters silently, so a
    // malformed value irreversibly rotated the credential to garbage while the
    // route answered 200 {rotated:true}. The create route validated; this did not.
    it("rejects a non-base64 value before the engine is touched", async () => {
      for (const value of ["not base64!!", "***", "AA=A"]) {
        const res = await app.request("/api/v1/secrets/test-key/rotate", {
          method: "POST",
          headers: { ...AUTH, "content-type": "application/json" },
          body: JSON.stringify({ value }),
        });
        expect(res.status).toBe(400);
      }
      expect(engine.rotateSecret).toHaveBeenCalledTimes(0);
    });

    it("rejects a non-string value", async () => {
      const res = await app.request("/api/v1/secrets/test-key/rotate", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ value: 42 }),
      });
      expect(res.status).toBe(400);
      expect(engine.rotateSecret).toHaveBeenCalledTimes(0);
    });

    it("refuses an empty value with a 400 naming value before the engine is touched", async () => {
      const res = await app.request("/api/v1/secrets/test-key/rotate", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ value: "" }),
      });
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: "value: Too small: expected string to have >=1 characters",
      });
      expect(engine.rotateSecret).toHaveBeenCalledTimes(0);
    });
  });

  describe("POST /api/v1/secrets and /:handle/rotate — the new value's buffer", () => {
    let from: MockInstance<typeof Buffer.from>;

    beforeEach(() => {
      from = vi.spyOn(Buffer, "from");
    });

    afterEach(() => {
      from.mockRestore();
    });

    async function post(path: string, body: Record<string, unknown>): Promise<Response> {
      return app.request(path, {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    }

    const create = (): Promise<Response> =>
      post("/api/v1/secrets", { name: "new-key", type: "api_key", value: VALUE_BASE64 });
    const rotate = (): Promise<Response> =>
      post("/api/v1/secrets/test-key/rotate", { value: VALUE_BASE64 });

    function expectOwnZeroed(handed: Uint8Array | undefined, atCall: number[]): void {
      const bytes = handed as Uint8Array;
      expect(atCall).toEqual(Array.from(new TextEncoder().encode(VALUE_TEXT)));
      expect([bytes.byteOffset, bytes.buffer.byteLength]).toEqual([0, bytes.byteLength]);
      expect(allZero(bytes)).toBe(true);
      expect(from.mock.calls.filter((args) => args[0] === VALUE_BASE64)).toHaveLength(0);
    }

    it("create decodes the value into one buffer of its own, which holds the value at the engine's call and is zero once the route answers", async () => {
      let handed: Uint8Array | undefined;
      let atCall: number[] = [];
      engine.createSecret.mockImplementation(async (input: { value?: Uint8Array }) => {
        handed = input.value;
        atCall = Array.from(input.value as Uint8Array);
        return CREATED;
      });

      const res = await create();

      expect(res.status).toBe(201);
      expectOwnZeroed(handed, atCall);
    });

    it("create zeroes that buffer when the engine refuses the create", async () => {
      let handed: Uint8Array | undefined;
      let atCall: number[] = [];
      engine.createSecret.mockImplementation(async (input: { value?: Uint8Array }) => {
        handed = input.value;
        atCall = Array.from(input.value as Uint8Array);
        throw VaultError.duplicateSecret("new-key");
      });

      const res = await create();

      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.DUPLICATE_SECRET);
      expectOwnZeroed(handed, atCall);
    });

    it("rotate decodes the value into one buffer of its own, which holds the value at the engine's call and is zero once the route answers", async () => {
      let handed: Uint8Array | undefined;
      let atCall: number[] = [];
      engine.rotateSecret.mockImplementation(async (_handle: string, newValue: Uint8Array) => {
        handed = newValue;
        atCall = Array.from(newValue);
      });

      const res = await rotate();

      expect(res.status).toBe(200);
      expectOwnZeroed(handed, atCall);
    });

    it("rotate zeroes that buffer when the engine refuses the rotation", async () => {
      let handed: Uint8Array | undefined;
      let atCall: number[] = [];
      engine.rotateSecret.mockImplementation(async (_handle: string, newValue: Uint8Array) => {
        handed = newValue;
        atCall = Array.from(newValue);
        throw VaultError.secretNotFound("test-key");
      });

      const res = await rotate();

      expect(res.status).toBe(404);
      expect(((await res.json()) as { error: string }).error).toBe(ErrorCode.SECRET_NOT_FOUND);
      expectOwnZeroed(handed, atCall);
    });

    const nextTurn = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

    it("create: an engine that reads the buffer a turn of the event loop after the call reads the value sent", async () => {
      let read: number[] = [];
      engine.createSecret.mockImplementation(async (input: { value?: Uint8Array }) => {
        await nextTurn();
        read = Array.from(input.value as Uint8Array);
        return CREATED;
      });

      const res = await create();

      expect(res.status).toBe(201);
      expect(read).toEqual(Array.from(new TextEncoder().encode(VALUE_TEXT)));
    });

    it("rotate: an engine that reads the buffer a turn of the event loop after the call reads the value sent", async () => {
      let read: number[] = [];
      engine.rotateSecret.mockImplementation(async (_handle: string, newValue: Uint8Array) => {
        await nextTurn();
        read = Array.from(newValue);
      });

      const res = await rotate();

      expect(res.status).toBe(200);
      expect(read).toEqual(Array.from(new TextEncoder().encode(VALUE_TEXT)));
    });
  });

  describe("POST /api/v1/secrets create validation", () => {
    it("rejects non-numeric expires_at", async () => {
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({ name: "new-key", type: "api_key", expires_at: "never" }),
      });
      expect(res.status).toBe(400);
    });

    it("refuses an expires_at past Date's range with a 400 naming the bound before the engine is touched", async () => {
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          name: "new-key",
          type: "api_key",
          expires_at: 8_640_000_000_000_001,
        }),
      });
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: ErrorCode.SCHEMA_VALIDATION_ERROR,
        message: "expires_at: Too big: expected number to be <=8640000000000000",
      });
      expect(engine.createSecret).toHaveBeenCalledTimes(0);
    });

    it("accepts valid numeric expires_at", async () => {
      const res = await app.request("/api/v1/secrets", {
        method: "POST",
        headers: { ...AUTH, "content-type": "application/json" },
        body: JSON.stringify({
          name: "new-key",
          type: "api_key",
          expires_at: Date.now() + 86400000,
        }),
      });
      expect(res.status).toBe(201);
    });

    it.each(NON_OBJECT_BODIES)(
      "refuses %s body with the framing message and never reaches the engine",
      async (_kind, raw) => {
        const res = await app.request("/api/v1/secrets", {
          method: "POST",
          headers: { ...AUTH, "content-type": "application/json" },
          body: raw,
        });
        expect(res.status).toBe(400);
        const body = (await res.json()) as { error: string; message: string };
        expect(body.error).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
        expect(body.message).toBe("Request body must be valid JSON");
        expect(engine.createSecret).toHaveBeenCalledTimes(0);
      },
    );
  });
});
