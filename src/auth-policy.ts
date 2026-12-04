import type { Toolkit } from 'effect/ai';

import { Context, Option, Schema } from 'effect';
import { McpServer } from 'effect/ai';

import type { DPoPConfig } from './dpop.ts';
import type { StepUpRequirement, ToolkitEntry, ToolkitRequirements } from './tool-annotations.ts';

import { DPoP, ProtectedToolkitTypeId, Public, Scopes, StepUp } from './tool-annotations.ts';

/**
 * JSON-RPC method that invokes a tool, whose target is carried in `params.name`.
 */
const TOOLS_CALL_METHOD = 'tools/call';

/**
 * MCP JSON-RPC methods (other than `tools/call`) whose target identifier is carried in
 * `params.name`.
 */
const NAME_PARAM_METHODS = new Set(['prompts/get']);

/**
 * MCP JSON-RPC methods whose target identifier is carried in `params.uri`.
 */
const URI_PARAM_METHODS = new Set([
  'resources/read',
  'resources/subscribe',
  'resources/unsubscribe',
]);

/**
 * JSON-RPC methods an anonymous caller may send when at least one tool is annotated
 * `McpAuth.Public`: connection setup, discovery, and listing tools. `tools/call` is allowed
 * separately, and only for public tools. Every other method requires a valid access token.
 */
const ANONYMOUS_METHODS = new Set([
  'initialize',
  'notifications/initialized',
  'ping',
  'server/discover',
  'tools/list',
]);

/**
 * RFC 6749 §3.3 `scope-token` (`1*( %x21 / %x23-5B / %x5D-7E )`), also used for `acr` values
 * because both are serialized space-delimited inside a quoted `WWW-Authenticate` parameter.
 */
const SCOPE_TOKEN_PATTERN = /^[\u0021\u0023-\u005B\u005D-\u007E]+$/;

/**
 * Minimal Effect Schema matching a single JSON-RPC message for operation extraction. `params` is
 * decoded separately so a malformed `params` value never hides the method.
 */
const JsonRpcOperationItem = Schema.Struct({
  /**
   * JSON-RPC method name (for example `tools/call` or `resources/read`). Absent on responses.
   */
  method: Schema.optional(Schema.String),

  /**
   * JSON-RPC `params`, decoded separately by `decodeParams`.
   */
  params: Schema.optional(Schema.Unknown),
});

/**
 * Cached decoder for validating untrusted JSON-RPC items without throwing.
 */
const decodeJsonRpcOperationItem = Schema.decodeUnknownOption(JsonRpcOperationItem);

/**
 * Cached decoder for a JSON-RPC `params` object carrying `name` or `uri`.
 */
const decodeParams = Schema.decodeUnknownOption(Schema.Record(Schema.String, Schema.Unknown));

/**
 * Cached decoder for a list of scope or `acr` strings coming from configuration or annotations.
 */
const decodeStringList = Schema.decodeUnknownOption(Schema.Array(Schema.String));

/**
 * Authorization rule of one tool, derived from its `McpAuth` annotations.
 */
export type ToolPolicy =
  | { readonly kind: 'public' }
  | {
      readonly kind: 'protected';
      readonly scopes: ReadonlyArray<string>;
      readonly stepUp: StepUpRequirement | undefined;
      readonly dpop: boolean;
    };

/**
 * Authorization rules of an MCP server, built once from its toolkits.
 */
export type AuthPolicy = {
  /**
   * Prototype-safe map from tool name to its rule. Tools missing from it are rejected.
   */
  readonly tools: ReadonlyMap<string, ToolPolicy>;

  /**
   * Annotations each rule was read from, by tool name. The MCP guard compares them with the
   * annotations of the tool registered on the server under that name, so a different tool
   * registered under the same name can't run with this rule.
   */
  readonly toolAnnotations: ReadonlyMap<string, Context.Context<never>>;

  /**
   * Scopes every protected request needs.
   */
  readonly baseScopes: ReadonlyArray<string>;

  /**
   * Whether at least one tool is annotated `McpAuth.Public`, which lets anonymous callers connect.
   */
  readonly allowsAnonymous: boolean;

  /**
   * Deduplicated union of base scopes and every tool's `McpAuth.Scopes`, advertised in RFC 9728
   * metadata.
   */
  readonly scopesSupported: ReadonlyArray<string>;
};

/**
 * Inputs used to build an `AuthPolicy`.
 */
export type AuthPolicyConfig = {
  /**
   * Toolkits registered on the MCP server, plain or wrapped with `McpAuth.toolkit`. Tool rules are
   * read from their annotations and combined with the toolkit's rules.
   */
  readonly toolkits?: ReadonlyArray<ToolkitEntry> | undefined;

  /**
   * Scopes every protected request needs.
   */
  readonly requiredScopes?: ReadonlyArray<string> | undefined;

  /**
   * Scopes advertised in `scopes_supported` without being required by any tool, such as
   * `offline_access`. Never enforced.
   */
  readonly additionalScopesSupported?: ReadonlyArray<string> | undefined;

  /**
   * DPoP settings. Without them, a tool or toolkit that requires DPoP throws at startup.
   */
  readonly dpop?: DPoPConfig | undefined;
};

/**
 * One JSON-RPC message of a request body: its method (absent on responses) and its target name or
 * URI when the method addresses one.
 */
export type JsonRpcOperation = {
  /**
   * JSON-RPC method, or `undefined` for responses and undecodable items.
   */
  readonly method: string | undefined;

  /**
   * Tool or prompt name, or resource URI, addressed by the method.
   */
  readonly target: string | undefined;
};

/**
 * Outcome of reconciling the optional `Mcp-Name` header against JSON-RPC body targets.
 */
export type OperationTargetResolution =
  | { readonly ok: true; readonly targets: ReadonlyArray<string> }
  | { readonly ok: false; readonly reason: string };

/**
 * A toolkit entry split into its toolkit and validated toolkit-wide rules.
 */
type UnwrappedToolkitEntry = {
  /**
   * The toolkit whose tools are read.
   */
  readonly toolkit: Toolkit.Any;

  /**
   * Rules of its `McpAuth.toolkit` wrapper, or `undefined` for a plain toolkit.
   */
  readonly requirements: ToolkitRequirements | undefined;
};

/**
 * Authorization requirements of one request, or the reason it cannot be authorized.
 */
export type RequestRequirements =
  | {
      readonly kind: 'unknown_tool';
      readonly tool: string | undefined;
    }
  | {
      readonly kind: 'requirements';

      /**
       * Whether the request may proceed without an access token.
       */
      readonly anonymousAllowed: boolean;

      /**
       * Scopes the token needs when the request is not anonymous-allowed.
       */
      readonly scopes: ReadonlyArray<string>;

      /**
       * Step-up requirements of every protected tool the request calls.
       */
      readonly stepUps: ReadonlyArray<StepUpRequirement>;

      /**
       * Whether a tool the request calls requires a DPoP-bound access token.
       */
      readonly dpop: boolean;
    };

/**
 * Builds the authorization rules of an MCP server from the `McpAuth` annotations of its toolkits.
 * Throws a `TypeError` for contradictory or malformed annotations, invalid scope tokens, and tool
 * names registered twice, so mistakes surface at startup instead of at request time.
 */
export const buildAuthPolicy = (config: AuthPolicyConfig): AuthPolicy => {
  rejectRemovedOptions(config);
  const baseScopes = validateScopes(config.requiredScopes ?? [], 'requiredScopes');
  const tools = new Map<string, ToolPolicy>();
  const toolAnnotations = new Map<string, Context.Context<never>>();
  const scopesSupported: Array<string> = [...baseScopes];
  let allowsAnonymous = false;
  for (const entry of config.toolkits ?? []) {
    const { toolkit, requirements } = unwrapToolkitEntry(entry);
    for (const tool of Object.values(toolkit.tools)) {
      const name = String(tool.name);
      if (tools.has(name)) {
        throw new TypeError(`Tool "${name}" is registered in more than one toolkit.`);
      }

      const policy = applyToolkitRequirements(
        name,
        readToolPolicy(name, tool.annotations),
        requirements,
      );
      if (policy.kind === 'protected' && policy.dpop && config.dpop === undefined) {
        throw new TypeError(
          `Tool "${name}" requires DPoP, but the auth config has no dpop settings.`,
        );
      }

      tools.set(name, policy);
      toolAnnotations.set(name, tool.annotations);
      if (policy.kind === 'public') {
        allowsAnonymous = true;
      } else {
        scopesSupported.push(...policy.scopes);
      }
    }
  }

  scopesSupported.push(
    ...validateScopes(config.additionalScopesSupported ?? [], 'additionalScopesSupported'),
  );
  return {
    tools,
    toolAnnotations,
    baseScopes,
    allowsAnonymous,
    scopesSupported: deduplicateStrings(scopesSupported),
  };
};

/**
 * Extracts every JSON-RPC message of a parsed body (a single object or a batch array) with its
 * method and target. `tools/call` and `prompts/get` map to `params.name`; `resources/read`,
 * `resources/subscribe`, and `resources/unsubscribe` map to `params.uri`.
 */
export const extractJsonRpcOperations = (body: unknown): ReadonlyArray<JsonRpcOperation> => {
  const items = Array.isArray(body) ? body : [body];
  return items.map(extractOperation);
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
 * Computes what a request needs from its JSON-RPC operations. A `tools/call` for a tool without a
 * rule (not in any configured toolkit, or without a string name) makes the whole request
 * `unknown_tool`. A request is anonymous-allowed only when the server has a public tool, the body
 * holds at least one message, and every message is either an anonymous-safe method or a call to a
 * public tool.
 */
export const resolveRequestRequirements = (
  policy: AuthPolicy,
  operations: ReadonlyArray<JsonRpcOperation>,
): RequestRequirements => {
  const scopes: Array<string> = [...policy.baseScopes];
  const stepUps: Array<StepUpRequirement> = [];
  let dpop = false;
  let anonymousAllowed = policy.allowsAnonymous && operations.length > 0;
  for (const operation of operations) {
    if (operation.method === TOOLS_CALL_METHOD) {
      const toolPolicy =
        operation.target === undefined ? undefined : policy.tools.get(operation.target);
      if (toolPolicy === undefined) {
        return { kind: 'unknown_tool', tool: operation.target };
      }

      if (toolPolicy.kind === 'protected') {
        anonymousAllowed = false;
        scopes.push(...toolPolicy.scopes);
        if (toolPolicy.stepUp !== undefined) {
          stepUps.push(toolPolicy.stepUp);
        }

        dpop ||= toolPolicy.dpop;
      }

      continue;
    }

    if (operation.method === undefined || !ANONYMOUS_METHODS.has(operation.method)) {
      anonymousAllowed = false;
    }
  }

  return {
    kind: 'requirements',
    anonymousAllowed,
    scopes: deduplicateStrings(scopes),
    stepUps,
    dpop,
  };
};

/**
 * Splits a toolkit entry into the toolkit and its toolkit-wide rules (`undefined` for a plain
 * toolkit).
 */
const unwrapToolkitEntry = (entry: ToolkitEntry): UnwrappedToolkitEntry => {
  if (!(ProtectedToolkitTypeId in entry)) {
    return { toolkit: entry, requirements: undefined };
  }

  const { scopes, stepUp, dpop } = entry.requirements;
  return {
    toolkit: entry.toolkit,
    requirements: {
      scopes: validateScopes(scopes ?? [], 'McpAuth.toolkit scopes'),
      stepUp: stepUp === undefined ? undefined : validateStepUp('McpAuth.toolkit stepUp', stepUp),
      dpop: readTrueFlag(dpop, 'McpAuth.toolkit dpop') ? true : undefined,
    },
  };
};

/**
 * Throws when `config` still carries an option of an earlier release, so an upgrade can't silently
 * drop a rule it used to configure. TypeScript only flags these on object literals, not on a config
 * object built elsewhere.
 */
const rejectRemovedOptions = (config: AuthPolicyConfig): void => {
  if ('toolScopes' in config) {
    throw new TypeError('toolScopes was removed: annotate each tool with McpAuth.Scopes instead.');
  }

  if ('scopesSupported' in config) {
    throw new TypeError(
      'scopesSupported was removed: scopes_supported is derived from requiredScopes and the McpAuth annotations. Use additionalScopesSupported for extra scopes.',
    );
  }
};

/**
 * Combines a tool's own rule with the rules of its `McpAuth.toolkit` wrapper. Throws when the tool
 * is public or sets its own step-up inside a toolkit that already does.
 */
const applyToolkitRequirements = (
  name: string,
  policy: ToolPolicy,
  requirements: ToolkitRequirements | undefined,
): ToolPolicy => {
  if (requirements === undefined) {
    return policy;
  }

  if (policy.kind === 'public') {
    throw new TypeError(
      `Tool "${name}" is annotated McpAuth.Public but belongs to a toolkit protected with McpAuth.toolkit.`,
    );
  }

  if (requirements.stepUp !== undefined && policy.stepUp !== undefined) {
    throw new TypeError(
      `Tool "${name}" sets McpAuth.StepUp but its toolkit already sets stepUp with McpAuth.toolkit.`,
    );
  }

  return {
    kind: 'protected',
    scopes: deduplicateStrings([...(requirements.scopes ?? []), ...policy.scopes]),
    stepUp: requirements.stepUp ?? policy.stepUp,
    dpop: requirements.dpop === true || policy.dpop,
  };
};

/**
 * Reads and validates the `McpAuth` annotations of one tool.
 */
const readToolPolicy = (name: string, annotations: Context.Context<never>): ToolPolicy => {
  // Options tell an annotation set to `undefined` apart from a missing one. A present annotation
  // must hold a valid value: `.annotate(McpAuth.DPoP, flag)` with an unset flag must not silently
  // drop the rule.
  const isPublic = Context.getOption(annotations, Public);
  const scopes = Context.getOption(annotations, Scopes);
  const stepUp = Context.getOption(annotations, StepUp);
  const dpopAnnotation = Context.getOption(annotations, DPoP);
  const dpop =
    Option.isSome(dpopAnnotation) &&
    readTrueFlag(dpopAnnotation.value, `McpAuth.DPoP of tool "${name}"`, true);
  if (Option.isSome(isPublic)) {
    // Read as `unknown`: `false` compiles, and must not make a tool public.
    const value: unknown = isPublic.value;
    if (value !== true) {
      throw new TypeError(
        `Tool "${name}" must annotate McpAuth.Public with true. Remove the annotation to protect the tool.`,
      );
    }

    if (Option.isSome(scopes) || Option.isSome(stepUp) || dpop) {
      throw new TypeError(
        `Tool "${name}" is annotated McpAuth.Public and cannot also require McpAuth.Scopes, McpAuth.StepUp, or McpAuth.DPoP.`,
      );
    }

    return { kind: 'public' };
  }

  return {
    kind: 'protected',
    scopes: Option.isSome(scopes)
      ? validateScopes(scopes.value, `McpAuth.Scopes of tool "${name}"`)
      : [],
    stepUp: Option.isSome(stepUp)
      ? validateStepUp(`McpAuth.StepUp of tool "${name}"`, stepUp.value)
      : undefined,
    dpop,
  };
};

/**
 * Reads an annotation or option that only accepts `true`. Takes `unknown` because `Tool.annotate`
 * doesn't narrow the value, so `false` compiles. Anything but `true` throws, and so does
 * `undefined` when `present` says the annotation was attached.
 */
const readTrueFlag = (value: unknown, label: string, present = false): boolean => {
  if ((present || value !== undefined) && value !== true) {
    throw new TypeError(`${label} must be true. Remove it to turn the requirement off.`);
  }

  return value === true;
};

/**
 * Validates that `scopes` is an array of RFC 6749 scope tokens and returns a deduplicated copy.
 * Takes `unknown` because JavaScript callers can pass a string or non-string entries.
 */
const validateScopes = (value: unknown, label: string): ReadonlyArray<string> => {
  const decoded = decodeStringList(value);
  if (Option.isNone(decoded)) {
    throw new TypeError(`${label} must be an array of strings.`);
  }

  const scopes = decoded.value;
  for (const scope of scopes) {
    if (!SCOPE_TOKEN_PATTERN.test(scope)) {
      throw new TypeError(`${label} contains an invalid scope token: ${JSON.stringify(scope)}.`);
    }
  }

  return deduplicateStrings(scopes);
};

/**
 * Validates a step-up requirement: at least one of non-empty `acrValues` or `maxAge`, `acr` values
 * that can be serialized in a challenge, and a non-negative integer `maxAge`. Returns a copy, so
 * later changes to the caller's object can't change the rule.
 */
const validateStepUp = (
  label: string,
  stepUp: StepUpRequirement | undefined,
): StepUpRequirement => {
  if (stepUp === undefined) {
    throw new TypeError(`${label} must set acrValues, maxAge, or both.`);
  }

  const { acrValues, maxAge } = stepUp;
  if (maxAge !== undefined && (!Number.isSafeInteger(maxAge) || maxAge < 0)) {
    throw new TypeError(`${label} must set maxAge to a non-negative integer number of seconds.`);
  }

  if (acrValues === undefined) {
    if (maxAge === undefined) {
      throw new TypeError(`${label} must set acrValues, maxAge, or both.`);
    }

    return { maxAge };
  }

  const decoded = decodeStringList(acrValues);
  if (Option.isNone(decoded)) {
    throw new TypeError(`${label} must set acrValues to an array of strings.`);
  }

  if (decoded.value.length === 0) {
    throw new TypeError(`${label} has an empty acrValues list.`);
  }

  for (const acr of decoded.value) {
    if (!SCOPE_TOKEN_PATTERN.test(acr)) {
      throw new TypeError(`${label} contains an invalid acr value: ${JSON.stringify(acr)}.`);
    }
  }

  return { acrValues: [...decoded.value], maxAge };
};

/**
 * Extracts the method and target of one untrusted JSON-RPC message.
 */
const extractOperation = (item: unknown): JsonRpcOperation => {
  const decoded = decodeJsonRpcOperationItem(item);
  if (Option.isNone(decoded)) {
    return { method: undefined, target: undefined };
  }

  const { method } = decoded.value;
  const params = decodeParams(decoded.value.params);
  if (method === undefined || Option.isNone(params)) {
    return { method, target: undefined };
  }

  if (method === TOOLS_CALL_METHOD || NAME_PARAM_METHODS.has(method)) {
    return { method, target: nonEmptyString(params.value['name']) };
  }

  if (URI_PARAM_METHODS.has(method)) {
    return { method, target: nonEmptyString(params.value['uri']) };
  }

  return { method, target: undefined };
};

/**
 * Returns `value` when it is a non-empty string, otherwise `undefined`.
 */
const nonEmptyString = (value: unknown): string | undefined =>
  typeof value === 'string' && value.length > 0 ? value : undefined;

/**
 * Deduplicates `values` while preserving first-seen order and dropping empty strings.
 */
export const deduplicateStrings = (values: ReadonlyArray<string>): ReadonlyArray<string> => {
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
