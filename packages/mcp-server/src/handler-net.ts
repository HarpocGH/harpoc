import { ProtocolError, ProtocolErrorCode, ResourceTemplate } from "@modelcontextprotocol/server";
import type {
  CompleteResourceTemplateCallback,
  McpServer,
  RegisteredPrompt,
  RegisteredResource,
  RegisteredResourceTemplate,
  RegisteredTool,
} from "@modelcontextprotocol/server";
import { ErrorCode, VaultError } from "@harpoc/shared";

export const HANDLER_FAILED_TEXT = "the request failed unexpectedly";

type Handler = (...params: never[]) => unknown;
type Updates = { callback?: Handler; template?: ResourceTemplate };
type Registered =
  RegisteredTool | RegisteredPrompt | RegisteredResource | RegisteredResourceTemplate;
type Answer = (text: string) => unknown;

/**
 * The text an agent reads for a refusal: `[<CODE>] <message>` for a `VaultError`, its message as
 * thrown, and `[INTERNAL_ERROR] the request failed unexpectedly` for anything else, nothing of it.
 */
export function refusalText(err: unknown): string {
  try {
    if (err instanceof VaultError) return `[${err.code}] ${err.message}`;
  } catch {
    // A proxy whose prototype trap throws is answered like any other foreign value.
  }
  return `[${ErrorCode.INTERNAL_ERROR}] ${HANDLER_FAILED_TEXT}`;
}

const toolRefusal: Answer = (text) => ({ content: [{ type: "text", text }], isError: true });

const protocolRefusal: Answer = (text) => {
  throw new ProtocolError(ProtocolErrorCode.InternalError, text);
};

function behindNet<T extends Handler>(callback: T, answer: Answer): T {
  return (async (...params: Parameters<T>) => {
    try {
      return await callback(...params);
    } catch (err) {
      return answer(refusalText(err));
    }
  }) as unknown as T;
}

function templateBehindNet(template: ResourceTemplate): ResourceTemplate {
  const list = template.listCallback;
  const complete: Record<string, CompleteResourceTemplateCallback> = {};
  for (const variable of template.uriTemplate.variableNames) {
    const callback = template.completeCallback(variable);
    if (callback !== undefined) complete[variable] = behindNet(callback, protocolRefusal);
  }
  return new ResourceTemplate(template.uriTemplate, {
    list: list === undefined ? undefined : behindNet(list, protocolRefusal),
    complete,
  });
}

function updatesBehindNet<R extends Registered>(registered: R, answer: Answer): R {
  const update = registered.update.bind(registered) as (updates: Updates) => void;
  registered.update = ((updates: Updates) =>
    update({
      ...updates,
      ...(updates.callback === undefined ? {} : { callback: behindNet(updates.callback, answer) }),
      ...(updates.template === undefined ? {} : { template: templateBehindNet(updates.template) }),
    })) as R["update"];
  return registered;
}

/**
 * Every tool handler, prompt, resource read and resource template callback registered on `server`
 * runs behind one net that answers every throw itself with `refusalText`: a tool's as its own
 * error result, any other callback's as a protocol error at -32603, so no foreign error's words
 * reach the agent.
 */
export function netted(server: McpServer): McpServer {
  const registerTool = server.registerTool.bind(server) as (
    name: string,
    config: unknown,
    callback: Handler,
  ) => RegisteredTool;
  const registerPrompt = server.registerPrompt.bind(server) as (
    name: string,
    config: unknown,
    callback: Handler,
  ) => RegisteredPrompt;
  const registerResource = server.registerResource.bind(server) as (
    name: string,
    uriOrTemplate: string | ResourceTemplate,
    config: unknown,
    callback: Handler,
  ) => RegisteredResource | RegisteredResourceTemplate;
  server.registerTool = ((name: string, config: unknown, callback: Handler) =>
    updatesBehindNet(
      registerTool(name, config, behindNet(callback, toolRefusal)),
      toolRefusal,
    )) as unknown as McpServer["registerTool"];
  server.registerPrompt = ((name: string, config: unknown, callback: Handler) =>
    updatesBehindNet(
      registerPrompt(name, config, behindNet(callback, protocolRefusal)),
      protocolRefusal,
    )) as unknown as McpServer["registerPrompt"];
  server.registerResource = ((
    name: string,
    uriOrTemplate: string | ResourceTemplate,
    config: unknown,
    callback: Handler,
  ) =>
    updatesBehindNet(
      registerResource(
        name,
        typeof uriOrTemplate === "string" ? uriOrTemplate : templateBehindNet(uriOrTemplate),
        config,
        behindNet(callback, protocolRefusal),
      ),
      protocolRefusal,
    )) as unknown as McpServer["registerResource"];
  return server;
}
