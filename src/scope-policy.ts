import { Option, Schema } from 'effect';
import { McpServer } from 'effect/ai';

import type { McpPrincipalData } from './mcp-principal.ts';

/**
 * MCP JSON-RPC methods whose target identifier is carried in `params.name`.
 */
const NAME_PARAM_METHODS = new Set(['tools/call', 'prompts/get']);

/**
 * MCP JSON-RPC methods whose target identifier is carried in `params.uri`.
 */
const URI_PARAM_METHODS = new Set([
  'resources/read',
  'resources/subscribe',
  'resources/unsubscribe',
]);

/**
 * Minimal Effect Schema matching a single JSON-RPC request object for operation target extraction.
 */
const JsonRpcOperationItem = Schema.Struct({
  /**
   * JSON-RPC method name (for example `tools/call` or `resources/read`).
   */
  method: Schema.String,

  /**
   * Optional JSON-RPC `params` object carrying `name` or `uri`.
   */
  params: Schema.optional(Schema.Record(Schema.String, Schema.Unknown)),
});

/**
 * Cached decoder for validating untrusted JSON-RPC items without throwing.
 */
const decodeJsonRpcOperationItem = Schema.decodeUnknownOption(JsonRpcOperationItem);

/**
 * Outcome of reconciling the optional `Mcp-Name` header against JSON-RPC body targets.
 */
export type OperationTargetResolution =
  | { readonly ok: true; readonly targets: ReadonlyArray<string> }
  | { readonly ok: false; readonly reason: string };

/**
 * Converts a plain `toolScopes` record into a prototype-safe `ReadonlyMap` once at middleware
 * construction time so lookups for keys such as `toString`, `constructor`, or `valueOf` never read
 * `Object.prototype`.
 */
export const buildToolScopeMap = (
  toolScopes: Readonly<Record<string, ReadonlyArray<string>>> | undefined,
): ReadonlyMap<string, ReadonlyArray<string>> => {
  const map = new Map<string, ReadonlyArray<string>>();
  if (toolScopes === undefined) {
    return map;
  }

  for (const [name, scopes] of Object.entries(toolScopes)) {
    map.set(name, [...scopes]);
  }

  return map;
};

/**
 * Extracts MCP operation targets from a parsed JSON-RPC body (either a single request object or a
 * JSON-RPC batch array). Maps `tools/call` and `prompts/get` to `params.name`, and
 * `resources/read`, `resources/subscribe`, and `resources/unsubscribe` to `params.uri`.
 */
export const extractJsonRpcTargets = (body: unknown): ReadonlyArray<string> => {
  const items = Array.isArray(body) ? body : [body];
  const targets: Array<string> = [];
  for (const item of items) {
    const target = extractItemTarget(item);
    if (target !== undefined) {
      targets.push(target);
    }
  }

  return targets;
};

/**
 * Reconciles the optional `Mcp-Name` header against targets extracted from the JSON-RPC POST body.
 * Fails when both header and body targets are present and disagree (including when the header fails
 * decoding), preventing `Mcp-Name` spoofing.
 */
export const resolveOperationTargets = (
  mcpNameHeader: string | undefined,
  bodyTargets: ReadonlyArray<string>,
): OperationTargetResolution => {
  const headerTarget =
    mcpNameHeader === undefined ? undefined : McpServer.decodeNameHeader(mcpNameHeader);
  if (mcpNameHeader !== undefined && bodyTargets.length > 0) {
    if (headerTarget === undefined || bodyTargets.some((target) => target !== headerTarget)) {
      return {
        ok: false,
        reason: 'Mcp-Name header does not match JSON-RPC request target.',
      };
    }
  }

  const combined = headerTarget === undefined ? [...bodyTargets] : [headerTarget, ...bodyTargets];
  return { ok: true, targets: deduplicateStrings(combined) };
};

/**
 * Computes the deduplicated union of `baseScopes` and every per-target scope list registered in
 * `toolScopeMap` for `targets`.
 */
export const resolveRequiredScopes = (
  baseScopes: ReadonlyArray<string>,
  toolScopeMap: ReadonlyMap<string, ReadonlyArray<string>>,
  targets: ReadonlyArray<string>,
): ReadonlyArray<string> => {
  const required: Array<string> = [...baseScopes];
  for (const target of targets) {
    const extraScopes = toolScopeMap.get(target);
    if (extraScopes !== undefined) {
      required.push(...extraScopes);
    }
  }

  return deduplicateStrings(required);
};

/**
 * Builds the step-up `scope` challenge list by combining scopes already held by `principal` with
 * the newly required scopes so re-authorization preserves existing grants.
 */
export const combineStepUpScopes = (
  principal: McpPrincipalData,
  requiredScopes: ReadonlyArray<string>,
): ReadonlyArray<string> => deduplicateStrings([...principal.scopes, ...requiredScopes]);

/**
 * Extracts the target name or URI from one untrusted JSON-RPC request item, or returns `undefined`
 * when the item is not a targeted MCP operation.
 */
const extractItemTarget = (item: unknown): string | undefined => {
  const decoded = decodeJsonRpcOperationItem(item);
  if (Option.isNone(decoded)) {
    return undefined;
  }

  const { method, params } = decoded.value;
  if (params === undefined) {
    return undefined;
  }

  if (NAME_PARAM_METHODS.has(method)) {
    const name = params['name'];
    return typeof name === 'string' && name.length > 0 ? name : undefined;
  }

  if (URI_PARAM_METHODS.has(method)) {
    const uri = params['uri'];
    return typeof uri === 'string' && uri.length > 0 ? uri : undefined;
  }

  return undefined;
};

/**
 * Deduplicates `values` while preserving first-seen order and dropping empty strings.
 */
const deduplicateStrings = (values: ReadonlyArray<string>): ReadonlyArray<string> => {
  const seen = new Set<string>();
  const result: Array<string> = [];
  for (const value of values) {
    if (value.length > 0 && !seen.has(value)) {
      seen.add(value);
      result.push(value);
    }
  }

  return result;
};
