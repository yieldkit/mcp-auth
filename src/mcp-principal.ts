import type { Option } from 'effect';

import { Context, Schema } from 'effect';

/**
 * Verified OAuth 2.1 access token claims exposed to MCP request handlers.
 */
export const McpPrincipalData = Schema.Struct({
  /**
   * Subject identifier (`sub`) of the authenticated user or workload.
   */
  subject: Schema.String,

  /**
   * OAuth 2.1 client identifier (`client_id`) that obtained the access token.
   */
  clientId: Schema.String,

  /**
   * Expected resource URI audience (`aud`) matched for this MCP server.
   */
  audience: Schema.String,

  /**
   * Granted OAuth 2.1 scopes parsed from the token's `scope` claim.
   */
  scopes: Schema.Array(Schema.String),

  /**
   * Optional unique token identifier (`jti`), or `null` when absent.
   */
  jti: Schema.NullOr(Schema.String),

  /**
   * Authorization server issuer URL (`iss`) that minted the access token.
   */
  issuer: Schema.String,

  /**
   * Expiration timestamp (`exp`) in Unix epoch seconds.
   */
  expiresAt: Schema.Finite,

  /**
   * Raw compact JWS bearer token presented in the `Authorization` header.
   */
  rawToken: Schema.String,

  /**
   * Full verified JWT payload claims map for downstream inspection.
   */
  claims: Schema.Record(Schema.String, Schema.Unknown),

  /**
   * RFC 7638 SHA-256 thumbprint of the key that signed the request's DPoP proof. Set by the
   * middleware only after the proof and the token's `cnf.jkt` binding were verified; any value a
   * token verifier puts here is discarded.
   */
  dpopKeyThumbprint: Schema.optional(Schema.String),
});

/**
 * TypeScript representation of a verified MCP OAuth 2.1 principal.
 */
export type McpPrincipalData = typeof McpPrincipalData.Type;

/**
 * Request-scoped Effect service holding the authenticated OAuth 2.1 principal for the current MCP
 * request. Declare it in the dependencies of protected tools, and attach `McpAuth.authenticated` to
 * their toolkit, which provides it. Public tools read `McpOptionalPrincipal` instead.
 */
export class McpPrincipal extends Context.Service<McpPrincipal, McpPrincipalData>()(
  '@yieldkit/mcp-auth/McpPrincipal',
) {}

/**
 * Request-scoped Effect service holding the caller's principal when the request carried a valid
 * access token, or `Option.none()` for an anonymous call. Declare it in the `dependencies` of tools
 * annotated `McpAuth.Public`, which run without a token and therefore must not depend on
 * `McpPrincipal`.
 */
export class McpOptionalPrincipal extends Context.Service<
  McpOptionalPrincipal,
  Option.Option<McpPrincipalData>
>()('@yieldkit/mcp-auth/McpOptionalPrincipal') {}

/**
 * Returns `true` when `principal` holds the exact requested OAuth 2.1 `scope`.
 */
export const hasScope = (principal: McpPrincipalData, scope: string): boolean =>
  principal.scopes.includes(scope);

/**
 * Returns `true` when `principal` holds every scope listed in `requiredScopes`. Returns `true` when
 * `requiredScopes` is empty.
 */
export const hasAllScopes = (
  principal: McpPrincipalData,
  requiredScopes: ReadonlyArray<string>,
): boolean => missingScopes(principal, requiredScopes).length === 0;

/**
 * Returns the deduplicated list of scopes from `requiredScopes` that are not granted to
 * `principal`, preserving their first-seen order.
 */
export const missingScopes = (
  principal: McpPrincipalData,
  requiredScopes: ReadonlyArray<string>,
): ReadonlyArray<string> => {
  const granted = new Set(principal.scopes);
  const seen = new Set<string>();
  const missing: Array<string> = [];
  for (const scope of requiredScopes) {
    if (!granted.has(scope) && !seen.has(scope)) {
      seen.add(scope);
      missing.push(scope);
    }
  }

  return missing;
};
