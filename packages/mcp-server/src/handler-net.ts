import { ResourceTemplate } from "@modelcontextprotocol/server";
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

function refusal(err: unknown): VaultError {
  try {
    if (err instanceof VaultError) return err;
  } catch {
    // A proxy whose prototype trap throws is answered like any other foreign value.
  }
  return new VaultError(ErrorCode.INTERNAL_ERROR, HANDLER_FAILED_TEXT);
}

function behindNet<T extends Handler>(callback: T): T {
  return (async (...params: Parameters<T>) => {
    try {
      return await callback(...params);
    } catch (err) {
      throw refusal(err);
    }
  }) as unknown as T;
}

function templateBehindNet(template: ResourceTemplate): ResourceTemplate {
  const list = template.listCallback;
  const complete: Record<string, CompleteResourceTemplateCallback> = {};
  for (const variable of template.uriTemplate.variableNames) {
    const callback = template.completeCallback(variable);
    if (callback !== undefined) complete[variable] = behindNet(callback);
  }
  return new ResourceTemplate(template.uriTemplate, {
    list: list === undefined ? undefined : behindNet(list),
    complete,
  });
}

function updatesBehindNet<R extends Registered>(registered: R): R {
  const update = registered.update.bind(registered) as (updates: Updates) => void;
  registered.update = ((updates: Updates) =>
    update({
      ...updates,
      ...(updates.callback === undefined ? {} : { callback: behindNet(updates.callback) }),
      ...(updates.template === undefined ? {} : { template: templateBehindNet(updates.template) }),
    })) as R["update"];
  return registered;
}

/**
 * Every tool handler, prompt, resource read and resource template callback registered on `server`
 * runs behind one net: a `VaultError` leaves as thrown, any other throw as `INTERNAL_ERROR`
 * with one fixed text, so no foreign error's words reach the agent.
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
      registerTool(name, config, behindNet(callback)),
    )) as unknown as McpServer["registerTool"];
  server.registerPrompt = ((name: string, config: unknown, callback: Handler) =>
    updatesBehindNet(
      registerPrompt(name, config, behindNet(callback)),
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
        behindNet(callback),
      ),
    )) as unknown as McpServer["registerResource"];
  return server;
}
