import type { Context } from 'effect';

import { Effect, Option } from 'effect';
import { McpSchema, McpServer } from 'effect/ai';

import type { AuthPolicy } from './auth-policy.ts';
import type { McpAuthConfig } from './http-middleware.ts';

import { buildAuthPolicy } from './auth-policy.ts';
import { emitAuthLog, stripUriQueryAndFragment } from './logger.ts';
import { McpOptionalPrincipal } from './mcp-principal.ts';
import { canonicalizeResourceUri } from './protected-resource.ts';

/**
 * A tool registration as listed by the `McpServer` service.
 */
type RegisteredTool = McpServer.McpServer['Service']['tools'][number];

/**
 * Why the guard refused a `tools/call`, or `undefined` when the call may run.
 */
type GuardRefusal = 'unconfigured_tool' | 'anonymous_protected_tool' | undefined;

/**
 * Global MCP middleware that runs around every `tools/call` and checks that the tool about to run
 * is the one whose `McpAuth` annotations the HTTP middleware enforced.
 *
 * The HTTP middleware decides from the tool name in the request body. Effect's `McpServer` keeps
 * only the last tool registered under a name, so a toolkit missing from `toolkits` could replace a
 * public tool and run under its rule. The guard compares the annotations of the registered tool
 * with the ones the rule was read from and fails the call with a JSON-RPC `InvalidRequest` error
 * when they differ, or when an anonymous caller reaches a tool that isn't public.
 *
 * Returns a layer to merge into the server's `registrations`. `McpAuth.layerHttp` does that for
 * you.
 */
export const makeMcpAuthGuard = (config: McpAuthConfig) => {
  const policy = buildAuthPolicy(config);
  const resource = stripUriQueryAndFragment(canonicalizeResourceUri(config.resource));
  return McpServer.middleware()(
    Effect.gen(function* () {
      const server = yield* McpServer.McpServer;
      return (effect, { method, target }) =>
        Effect.gen(function* () {
          if (method !== 'tools/call') {
            return yield* effect;
          }

          const caller = yield* McpOptionalPrincipal;
          const refusal = checkToolCall(policy, server.tools, target, Option.isSome(caller));
          if (refusal !== undefined) {
            yield* emitAuthLog(config.logger, 'warn', `mcp.auth.${refusal}`, {
              resource,
              tool: stripUriQueryAndFragment(target),
            });
            return yield* new McpSchema.InvalidRequest({
              message: 'Tool is not covered by the auth configuration.',
            });
          }

          return yield* effect;
        });
    }),
  ).layerGlobal;
};

/**
 * Compares the tool registered under `name` with the rule the policy holds for that name.
 */
const checkToolCall = (
  policy: AuthPolicy,
  registered: ReadonlyArray<RegisteredTool>,
  name: string,
  authenticated: boolean,
): GuardRefusal => {
  const live = registered.find((entry) => entry.tool.name === name);
  const expected: Context.Context<never> | undefined = policy.toolAnnotations.get(name);
  const rule = policy.tools.get(name);
  if (
    live === undefined ||
    expected === undefined ||
    rule === undefined ||
    live.annotations !== expected
  ) {
    return 'unconfigured_tool';
  }

  if (!authenticated && rule.kind !== 'public') {
    return 'anonymous_protected_tool';
  }

  return undefined;
};
