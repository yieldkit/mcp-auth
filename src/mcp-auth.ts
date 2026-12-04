import type { Array as Arr } from 'effect';
import type { McpProtocol } from 'effect/ai';

import { Effect, Layer, Option } from 'effect';
import { McpSchema, McpServer } from 'effect/ai';

import type { McpAuthConfig } from './http-middleware.ts';

import { makeMcpAuthMiddleware } from './http-middleware.ts';
import { makeMcpAuthGuard } from './mcp-guard.ts';
import { McpOptionalPrincipal, McpPrincipal } from './mcp-principal.ts';

export type {
  ProtectedToolkit,
  StepUpRequirement,
  ToolkitEntry,
  ToolkitRequirements,
} from './tool-annotations.ts';
export {
  DPoP,
  ProtectedToolkitTypeId,
  Public,
  Scopes,
  StepUp,
  toolkit,
} from './tool-annotations.ts';

/**
 * MCP middleware that provides `McpPrincipal` to the tools of the toolkits it is attached to.
 * Attach it to every toolkit whose handlers read the authenticated caller:
 *
 * ```ts
 * McpServer.toolkit(NotesToolkit).pipe(
 *   Layer.provide(McpAuth.authenticated.layer),
 *   Layer.provide(NotesHandlers),
 * );
 * ```
 *
 * A tool that declares `McpPrincipal` in its `dependencies` does not compile until this middleware
 * is attached to its toolkit. Keep public tools in a toolkit without it: when it runs without a
 * verified caller it fails with a JSON-RPC `InvalidRequest` error instead of running the tool.
 */
export const authenticated = McpServer.middleware<{ provides: McpPrincipal }>()((effect) =>
  Effect.gen(function* () {
    const principal = yield* McpOptionalPrincipal;
    if (Option.isNone(principal)) {
      return yield* new McpSchema.InvalidRequest({ message: 'Authentication required.' });
    }

    return yield* Effect.provideService(effect, McpPrincipal, principal.value);
  }),
);

/**
 * Global MCP middleware checking that each `tools/call` runs the tool whose annotations were
 * enforced. `McpAuth.layerHttp` installs it; merge it into `registrations` yourself only when you
 * build the endpoint with `McpServer.layerHttp` or `McpServer.layerHttpRequestScoped` directly.
 */
export const guard = makeMcpAuthGuard;

/**
 * Options of `McpServer.layerHttp`.
 */
type McpServerHttpOptions<
  Protocols extends Arr.NonEmptyReadonlyArray<McpProtocol.ProtocolAdapter>,
  RA,
  RE,
  RR,
> = Parameters<typeof McpServer.layerHttp<Protocols, RA, RE, RR>>[0];

/**
 * `McpServer.layerHttp` with OAuth 2.1 authorization: takes the same options plus `auth`, the
 * `McpAuthConfig` listing every registered toolkit. It authenticates requests with
 * `makeMcpAuthMiddleware(auth)` and adds `McpAuth.guard(auth)` to `registrations`, so a tool
 * registered without an auth rule can never run under another tool's rule.
 *
 * ```ts
 * McpAuth.layerHttp({
 *   name: 'notes-mcp',
 *   version: '1.0.0',
 *   path: '/mcp',
 *   protocols: [McpProtocol.v2026_07_28],
 *   registrations,
 *   auth: authConfig,
 * });
 * ```
 */
export const layerHttp = <
  const Protocols extends Arr.NonEmptyReadonlyArray<McpProtocol.ProtocolAdapter>,
  RA = never,
  RE = never,
  RR = never,
>(
  options: McpServerHttpOptions<Protocols, RA, RE, RR> & {
    /**
     * Auth configuration, also passed to `protectedResourceMetadataRoutes`.
     */
    readonly auth: McpAuthConfig;
  },
) => {
  const { auth, registrations, ...server } = options;
  const guarded =
    registrations === undefined
      ? makeMcpAuthGuard(auth)
      : Layer.mergeAll(registrations, makeMcpAuthGuard(auth));
  return McpServer.layerHttp({ ...server, registrations: guarded }).pipe(
    Layer.provide(makeMcpAuthMiddleware(auth).layer),
  );
};
