import { describe, expect, it } from "vitest";
import { McpServer, ProtocolError, ResourceTemplate } from "@modelcontextprotocol/server";
import { ErrorCode, VaultError, vaultText } from "@harpoc/shared";
import { connectInMemoryClient, expectAbsent, invokeHandler } from "@harpoc/test-utils";
import type { InMemoryMcpClient } from "@harpoc/test-utils";
import { netted, refusalText } from "./handler-net.js";

const MARKER = "zq-foreign-text-marker";
const FAILED = "[INTERNAL_ERROR] the request failed unexpectedly";
const LOCKED = "[VAULT_LOCKED] Vault is locked";

const STATIC_URI = "test://static";
const TEMPLATE_URI = "test://items/{id}";
const ITEM_URI = "test://items/a";

function throwingMessage(base: object): object {
  return Object.defineProperty(base, "message", {
    get() {
      throw new Error(MARKER);
    },
  });
}

const THROWN: Array<{ label: string; thrown: () => unknown }> = [
  { label: "an Error", thrown: () => new Error(MARKER) },
  { label: "a string", thrown: () => MARKER },
  { label: "undefined", thrown: () => undefined },
  { label: "an object whose message getter throws", thrown: () => throwingMessage({}) },
  { label: "an Error whose message getter throws", thrown: () => throwingMessage(new Error()) },
  {
    label: "a Proxy whose getPrototypeOf throws",
    thrown: () =>
      new Proxy(
        {},
        {
          getPrototypeOf() {
            throw new Error(MARKER);
          },
        },
      ),
  },
];

/** A tool, a static resource and a template whose read and list callbacks each throw `thrown()`. */
function throwingServer(thrown: () => unknown): McpServer {
  const server = netted(new McpServer({ name: "net-test", version: "0.0.0" }));
  const fail = (): never => {
    throw thrown();
  };
  server.registerTool("fails", { description: "throws" }, fail);
  server.registerResource("static", STATIC_URI, { mimeType: "text/plain" }, fail);
  server.registerResource(
    "items",
    new ResourceTemplate(TEMPLATE_URI, { list: fail }),
    { mimeType: "text/plain" },
    fail,
  );
  return server;
}

interface Refusal {
  message: string;
  code: unknown;
  data: unknown;
}

async function refusalOf(call: () => Promise<unknown>): Promise<Refusal> {
  let thrown: unknown;
  try {
    await call();
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(Error);
  const { message, code, data } = thrown as Error & { code?: unknown; data?: unknown };
  return { message, code, data };
}

/** The four answers of `throwingServer`: the tool's text and the three resource refusals. */
async function answersOf(client: InMemoryMcpClient): Promise<{
  tool: { isError?: boolean; text: string };
  read: Refusal;
  templateRead: Refusal;
  templateList: Refusal;
}> {
  const result = await client.callTool("fails", {});
  return {
    tool: { isError: result.isError, text: (result.content[0] as { text: string }).text },
    read: await refusalOf(() => client.readResource(STATIC_URI)),
    templateRead: await refusalOf(() => client.readResource(ITEM_URI)),
    templateList: await refusalOf(() => client.client.listResources()),
  };
}

describe("refusalText", () => {
  it.each([
    { label: "a locked vault", err: VaultError.vaultLocked(), text: LOCKED },
    {
      label: "an access refusal",
      err: VaultError.accessDenied("Token lacks permission: use"),
      text: "[ACCESS_DENIED] Access denied: Token lacks permission: use",
    },
    {
      label: "a message that holds brackets, a line feed and a code of its own",
      err: new VaultError(ErrorCode.INVALID_INPUT, "[ACCESS_DENIED] a [b]\n  c "),
      text: "[INVALID_INPUT] [ACCESS_DENIED] a [b]\n  c ",
    },
    {
      label: "a recorded error with details",
      err: new VaultError(ErrorCode.URL_NOT_ALLOWED, vaultText`URL not in secret allowlist`, {
        url: "https://api.example.com/x",
      }),
      text: "[URL_NOT_ALLOWED] URL not in secret allowlist",
    },
  ])("$label reads [<CODE>] and its message byte for byte", ({ err, text }) => {
    expect(refusalText(err)).toBe(text);
  });

  it.each(THROWN)("$label reads the one fixed text, nothing of the value", ({ thrown }) => {
    const text = refusalText(thrown());
    expectAbsent(text, MARKER, "the refusal's text");
    expect(text).toBe(FAILED);
  });
});

describe("netted", () => {
  it("answers the server it was given", () => {
    const server = new McpServer({ name: "net-test", version: "0.0.0" });
    expect(netted(server)).toBe(server);
  });

  it.each(THROWN)(
    "a tool, a static read, a template read and a template list that throw $label answer [INTERNAL_ERROR] and the fixed text, never the thrown value's words",
    async ({ thrown }) => {
      const client = await connectInMemoryClient(throwingServer(thrown));
      try {
        const answers = await answersOf(client);
        expectAbsent(answers.tool.text, MARKER, "the tool's text");
        for (const refusal of [answers.read, answers.templateRead, answers.templateList]) {
          expectAbsent(refusal.message, MARKER, "the refusal's message");
          expect(refusal.data).toBeUndefined();
        }
        expect(answers.tool).toEqual({ isError: true, text: FAILED });
        for (const refusal of [answers.read, answers.templateRead, answers.templateList]) {
          expect(refusal.message).toBe(FAILED);
          expect(refusal.code).toBe(-32603);
        }
      } finally {
        await client.close();
      }
    },
  );

  it("a thrown VaultError answers [<CODE>] <message>, the tool's text and each resource refusal's message at -32603", async () => {
    const client = await connectInMemoryClient(throwingServer(() => VaultError.vaultLocked()));
    try {
      const answers = await answersOf(client);
      expect(answers.tool).toEqual({ isError: true, text: LOCKED });
      for (const refusal of [answers.read, answers.templateRead, answers.templateList]) {
        expect(refusal).toEqual({ message: LOCKED, code: -32603, data: undefined });
      }
    } finally {
      await client.close();
    }
  });

  it("the net's own refusal is a protocol error at -32603 that carries [INTERNAL_ERROR] and nothing of the error, and a VaultError leaves as one that carries its code and message", async () => {
    const locked = VaultError.vaultLocked();
    let failing: unknown;
    const server = netted(new McpServer({ name: "net-test", version: "0.0.0" }));
    server.registerResource(
      "items",
      new ResourceTemplate(TEMPLATE_URI, {
        list: () => {
          throw failing;
        },
      }),
      { mimeType: "text/plain" },
      () => ({ contents: [] }),
    );
    const seen: unknown[] = [];
    for (const value of [new Error(MARKER), locked]) {
      failing = value;
      try {
        await invokeHandler(server, "resources/list", {});
      } catch (err) {
        seen.push(err);
      }
    }
    const [netRefusal, passed] = seen;
    expectAbsent((netRefusal as Error).message, MARKER, "the refusal's message");
    for (const refusal of [netRefusal, passed]) {
      expect(refusal).toBeInstanceOf(ProtocolError);
      expect((refusal as ProtocolError).code).toBe(-32603);
      expect((refusal as ProtocolError).data).toBeUndefined();
      expect((refusal as ProtocolError).cause).toBeUndefined();
    }
    expect((netRefusal as ProtocolError).message).toBe(FAILED);
    expect((passed as ProtocolError).message).toBe(LOCKED);
  });

  it("a template's completion callback runs behind the net", async () => {
    const server = netted(new McpServer({ name: "net-test", version: "0.0.0" }));
    server.registerResource(
      "items",
      new ResourceTemplate(TEMPLATE_URI, {
        list: undefined,
        complete: {
          id: () => {
            throw new Error(MARKER);
          },
        },
      }),
      { mimeType: "text/plain" },
      () => ({ contents: [] }),
    );
    const client = await connectInMemoryClient(server);
    try {
      const refusal = await refusalOf(() =>
        client.client.complete({
          ref: { type: "ref/resource", uri: TEMPLATE_URI },
          argument: { name: "id", value: "a" },
        }),
      );
      expectAbsent(refusal.message, MARKER, "the refusal's message");
      expect(refusal).toEqual({ message: FAILED, code: -32603, data: undefined });
    } finally {
      await client.close();
    }
  });

  it("a prompt's callback, as registered and as installed through update(), runs behind the net, and a VaultError answers its code and message", async () => {
    const locked = VaultError.vaultLocked();
    let failing: unknown;
    const fail = (): never => {
      throw failing;
    };
    const server = netted(new McpServer({ name: "net-test", version: "0.0.0" }));
    server.registerPrompt("fails", { description: "throws" }, fail);
    const updated = server.registerPrompt("updated", { description: "throws later" }, () => ({
      messages: [],
    }));
    updated.update({ callback: fail });
    const client = await connectInMemoryClient(server);
    try {
      const refusals: Refusal[] = [];
      for (const name of ["fails", "updated"]) {
        failing = new Error(MARKER);
        refusals.push(await refusalOf(() => client.client.getPrompt({ name })));
      }
      failing = locked;
      const passed = await refusalOf(() => client.client.getPrompt({ name: "fails" }));
      for (const refusal of refusals)
        expectAbsent(refusal.message, MARKER, "the refusal's message");
      for (const refusal of refusals) {
        expect(refusal).toEqual({ message: FAILED, code: -32603, data: undefined });
      }
      expect(passed).toEqual({ message: LOCKED, code: -32603, data: undefined });
    } finally {
      await client.close();
    }
  });

  it("a callback or a template installed later through update() runs behind the net too", async () => {
    const server = netted(new McpServer({ name: "net-test", version: "0.0.0" }));
    const fail = (): never => {
      throw new Error(MARKER);
    };
    const answer = () => ({ contents: [] });
    const tool = server.registerTool("fails", { description: "throws" }, () => ({
      content: [],
    }));
    const resource = server.registerResource(
      "static",
      STATIC_URI,
      { mimeType: "text/plain" },
      answer,
    );
    const template = server.registerResource(
      "items",
      new ResourceTemplate(TEMPLATE_URI, { list: undefined }),
      { mimeType: "text/plain" },
      answer,
    );
    tool.update({ callback: fail });
    resource.update({ callback: fail });
    template.update({
      template: new ResourceTemplate(TEMPLATE_URI, { list: fail }),
      callback: fail,
    });
    const client = await connectInMemoryClient(server);
    try {
      const answers = await answersOf(client);
      expectAbsent(answers.tool.text, MARKER, "the tool's text");
      for (const refusal of [answers.read, answers.templateRead, answers.templateList]) {
        expectAbsent(refusal.message, MARKER, "the refusal's message");
      }
      expect(answers.tool).toEqual({ isError: true, text: FAILED });
      for (const refusal of [answers.read, answers.templateRead, answers.templateList]) {
        expect(refusal).toEqual({ message: FAILED, code: -32603, data: undefined });
      }
    } finally {
      await client.close();
    }
  });

  it("a VaultError a tool installed later through update() throws answers its code and message as the tool's error result", async () => {
    const server = netted(new McpServer({ name: "net-test", version: "0.0.0" }));
    const tool = server.registerTool("fails", { description: "throws" }, () => ({
      content: [],
    }));
    tool.update({
      callback: () => {
        throw VaultError.secretNotFound("secret://gone");
      },
    });
    const client = await connectInMemoryClient(server);
    try {
      const result = await client.callTool("fails", {});
      expect(result).toEqual({
        content: [{ type: "text", text: "[SECRET_NOT_FOUND] Secret not found: secret://gone" }],
        isError: true,
      });
    } finally {
      await client.close();
    }
  });
});
