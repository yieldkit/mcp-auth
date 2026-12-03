import type { Toolkit } from 'effect/ai';

import { Context } from 'effect';

/**
 * Tool annotation that lets anonymous callers invoke the tool. Attach it with
 * `Tool.make(...).annotate(McpAuth.Public, true)`.
 *
 * A public tool runs without a Bearer token, so its handler must read the caller through
 * `McpOptionalPrincipal` rather than `McpPrincipal`. A token that is sent with the call is still
 * verified, and an invalid token is still rejected with `401`. A public tool cannot also carry
 * `McpAuth.Scopes` or `McpAuth.StepUp`; `makeMcpAuthMiddleware` throws when it does.
 */
export class Public extends Context.Service<Public, true>()('@yieldkit/mcp-auth/Public') {}

/**
 * Tool annotation listing the OAuth 2.1 scopes a caller needs, on top of the middleware's
 * `requiredScopes`, to invoke the tool. Attach it with `Tool.make(...).annotate(McpAuth.Scopes,
 * ['notes:write'])`.
 *
 * A call whose access token lacks any of these scopes receives `403 Forbidden` with an
 * `insufficient_scope` challenge listing the scopes the client should request.
 */
export class Scopes extends Context.Service<Scopes, ReadonlyArray<string>>()(
  '@yieldkit/mcp-auth/Scopes',
) {}

/**
 * Authentication strength a tool requires, following RFC 9470 (OAuth 2.0 Step Up Authentication
 * Challenge Protocol). Set `acrValues`, `maxAge`, or both.
 */
export type StepUpRequirement =
  | {
      /**
       * Acceptable Authentication Context Class References. The token's `acr` claim must equal one
       * of them.
       */
      readonly acrValues: ReadonlyArray<string>;

      /**
       * Maximum age in seconds of the user's authentication, measured from the token's `auth_time`
       * claim.
       */
      readonly maxAge?: number | undefined;
    }
  | {
      /**
       * Acceptable Authentication Context Class References. The token's `acr` claim must equal one
       * of them.
       */
      readonly acrValues?: ReadonlyArray<string> | undefined;

      /**
       * Maximum age in seconds of the user's authentication, measured from the token's `auth_time`
       * claim.
       */
      readonly maxAge: number;
    };

/**
 * Tool annotation requiring RFC 9470 step-up authentication. Attach it with
 * `Tool.make(...).annotate(McpAuth.StepUp, { acrValues: ['urn:example:mfa'], maxAge: 300 })`.
 *
 * A call whose token has the wrong `acr`, or an `auth_time` older than `maxAge`, receives `401
 * Unauthorized` with `error="insufficient_user_authentication"` and the `acr_values` and `max_age`
 * the client should send to the authorization server.
 */
export class StepUp extends Context.Service<StepUp, StepUpRequirement>()(
  '@yieldkit/mcp-auth/StepUp',
) {}

/**
 * Tool annotation requiring a DPoP-bound access token (RFC 9449) for the tool. Attach it with
 * `Tool.make(...).annotate(McpAuth.DPoP, true)`. Needs `dpop` on the auth config.
 *
 * A call with a Bearer token receives `401 Unauthorized` with a `DPoP` challenge, so a stolen token
 * can't call the tool without the client's private key.
 */
export class DPoP extends Context.Service<DPoP, true>()('@yieldkit/mcp-auth/DPoP') {}

/**
 * Auth rules applied to every tool of a toolkit.
 */
export type ToolkitRequirements = {
  /**
   * Scopes every tool of the toolkit needs, combined with each tool's own `McpAuth.Scopes`.
   */
  readonly scopes?: ReadonlyArray<string> | undefined;

  /**
   * RFC 9470 step-up requirement of every tool of the toolkit. A tool of the toolkit cannot carry
   * its own `McpAuth.StepUp`.
   */
  readonly stepUp?: StepUpRequirement | undefined;

  /**
   * Whether every tool of the toolkit needs a DPoP-bound access token, like `McpAuth.DPoP`.
   */
  readonly dpop?: true | undefined;
};

/**
 * Key marking a `ProtectedToolkit`, which tells it apart from a plain toolkit.
 */
export const ProtectedToolkitTypeId = '~@yieldkit/mcp-auth/ProtectedToolkit';

/**
 * A toolkit paired with auth rules for all of its tools, created by `McpAuth.toolkit`.
 */
export type ProtectedToolkit = {
  /**
   * Marker identifying a `ProtectedToolkit`.
   */
  readonly [ProtectedToolkitTypeId]: typeof ProtectedToolkitTypeId;

  /**
   * The toolkit whose tools all receive `requirements`.
   */
  readonly toolkit: Toolkit.Any;

  /**
   * Auth rules applied to every tool of `toolkit`.
   */
  readonly requirements: ToolkitRequirements;
};

/**
 * A toolkit entry accepted by `makeMcpAuthMiddleware`: a plain toolkit, or one wrapped with
 * `McpAuth.toolkit`.
 */
export type ToolkitEntry = Toolkit.Any | ProtectedToolkit;

/**
 * Applies auth rules to every tool of `toolkit`, including tools added to it later. Pass the result
 * in the `toolkits` of `makeMcpAuthMiddleware`, and register the toolkit itself with
 * `McpServer.toolkit` as usual:
 *
 * ```ts
 * toolkits: [NotesToolkit, McpAuth.toolkit(AdminToolkit, { scopes: ['notes:admin'] })];
 * ```
 *
 * Each tool needs the toolkit's scopes plus its own `McpAuth.Scopes`. `makeMcpAuthMiddleware`
 * throws when a tool of a protected toolkit is annotated `McpAuth.Public`, or carries its own
 * `McpAuth.StepUp` while the toolkit sets one, so no tool can weaken the toolkit's rules.
 */
export const toolkit = (
  target: Toolkit.Any,
  requirements: ToolkitRequirements,
): ProtectedToolkit => ({
  [ProtectedToolkitTypeId]: ProtectedToolkitTypeId,
  toolkit: target,
  requirements,
});
