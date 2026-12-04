import type { Layer } from 'effect';

import { Schema } from 'effect';
import { HttpRouter, HttpServerResponse } from 'effect/http';

import type { DPoPConfig } from './dpop.ts';
import type { ToolkitEntry } from './tool-annotations.ts';

import { buildAuthPolicy } from './auth-policy.ts';
import { resolveDPoPConfig } from './dpop.ts';

/**
 * Well-known prefix defined by RFC 9728 §3.1 for OAuth 2.0 Protected Resource Metadata.
 */
const WELL_KNOWN_PROTECTED_RESOURCE_PATH = '/.well-known/oauth-protected-resource';

/**
 * Public cache policy applied to Protected Resource Metadata responses (5 minutes).
 */
const METADATA_CACHE_CONTROL = 'public, max-age=300';

/**
 * HTTP methods allowed by CORS preflight responses on Protected Resource Metadata endpoints.
 */
const METADATA_CORS_ALLOWED_METHODS = 'GET, OPTIONS';

/**
 * Request headers allowed by CORS preflight responses on Protected Resource Metadata endpoints.
 */
const METADATA_CORS_ALLOWED_HEADERS = 'Authorization, Content-Type, MCP-Protocol-Version';

/**
 * HTTP status code returned for CORS preflight `OPTIONS` requests.
 */
const HTTP_NO_CONTENT = 204;

/**
 * Trailing-slash pattern stripped when normalizing resource paths for RFC 9728 URL insertion.
 */
const TRAILING_SLASHES_PATTERN = /\/+$/;

/**
 * URL schemes permitted for HTTP(S) protected resource identifiers and RFC 9728 metadata URLs.
 */
const ALLOWED_RESOURCE_PROTOCOLS = new Set(['http:', 'https:']);

/**
 * Options for `protectedResourceMetadataRoutes`.
 */
export type ProtectedResourceMetadataRoutesOptions = {
  /**
   * Whether to also register the origin-wide `/.well-known/oauth-protected-resource` alias when
   * `config.resource` has a non-root path. Set to `false` when mounting metadata for multiple
   * non-root MCP endpoints on the same `HttpRouter`. Defaults to `true`.
   */
  readonly includeRootAlias?: boolean | undefined;
};

/**
 * Supported RFC 6750 Bearer token transport methods advertised in RFC 9728 metadata.
 */
export const BearerMethod = Schema.Literals(['header', 'body', 'query']);

/**
 * RFC 9728 OAuth 2.0 Protected Resource Metadata JSON document schema.
 */
export const ProtectedResourceMetadata = Schema.Struct({
  /**
   * Canonical URI identifier of the protected MCP resource server.
   */
  resource: Schema.String,

  /**
   * Optional authorization server issuer URLs trusted to mint access tokens for `resource`.
   */
  authorization_servers: Schema.optional(Schema.Array(Schema.String)),

  /**
   * Optional OAuth 2.1 scopes understood by this protected resource server.
   */
  scopes_supported: Schema.optional(Schema.Array(Schema.String)),

  /**
   * Optional supported RFC 6750 Bearer token presentation methods (defaults to `["header"]`).
   */
  bearer_methods_supported: Schema.optional(Schema.Array(BearerMethod)),

  /**
   * Optional human-readable name for the protected resource shown during OAuth consent.
   */
  resource_name: Schema.optional(Schema.String),

  /**
   * Optional URL pointing to human-readable documentation for the protected resource.
   */
  resource_documentation: Schema.optional(Schema.String),

  /**
   * RFC 9449 algorithms the resource accepts for DPoP proofs. Present when DPoP is enabled.
   */
  dpop_signing_alg_values_supported: Schema.optional(Schema.Array(Schema.String)),

  /**
   * RFC 9449 flag: whether the resource only accepts DPoP-bound access tokens.
   */
  dpop_bound_access_tokens_required: Schema.optional(Schema.Boolean),
});

/**
 * TypeScript representation of an RFC 9728 Protected Resource Metadata document.
 */
export type ProtectedResourceMetadata = typeof ProtectedResourceMetadata.Type;

/**
 * Configuration required to publish RFC 9728 Protected Resource Metadata for an MCP server.
 */
export type ProtectedResourceMetadataConfig = {
  /**
   * Canonical resource URI of the MCP endpoint (for example `https://mcp.example.com/mcp`).
   */
  readonly resource: string;

  /**
   * Issuer URL of the OAuth 2.1 / OIDC Authorization Server protecting this resource.
   */
  readonly authorizationServer: string;

  /**
   * Toolkits registered on the MCP server. Their `McpAuth` scopes are advertised in
   * `scopes_supported`.
   */
  readonly toolkits?: ReadonlyArray<ToolkitEntry> | undefined;

  /**
   * Base scopes required on every authenticated request, advertised in `scopes_supported`.
   */
  readonly requiredScopes?: ReadonlyArray<string> | undefined;

  /**
   * DPoP settings, advertised as `dpop_signing_alg_values_supported` and
   * `dpop_bound_access_tokens_required`.
   */
  readonly dpop?: DPoPConfig | undefined;

  /**
   * Scopes advertised in `scopes_supported` without being required by any tool, such as
   * `offline_access`.
   */
  readonly additionalScopesSupported?: ReadonlyArray<string> | undefined;

  /**
   * Optional human-readable display name for this MCP server.
   */
  readonly resourceName?: string | undefined;

  /**
   * Optional URL to documentation describing this MCP server.
   */
  readonly resourceDocumentation?: string | undefined;
};

/**
 * Mutable builder shape used to assemble a `ProtectedResourceMetadata` document without conditional
 * object spreads.
 */
type MutableProtectedResourceMetadata = {
  /**
   * Canonical resource URI.
   */
  resource: string;

  /**
   * Trusted authorization server issuer URLs.
   */
  authorization_servers: Array<string>;

  /**
   * Optional supported OAuth 2.1 scopes.
   */
  scopes_supported?: Array<string>;

  /**
   * Supported RFC 6750 Bearer methods.
   */
  bearer_methods_supported: Array<typeof BearerMethod.Type>;

  /**
   * Optional resource display name.
   */
  resource_name?: string;

  /**
   * Optional resource documentation URL.
   */
  resource_documentation?: string;

  /**
   * DPoP proof algorithms, when DPoP is enabled.
   */
  dpop_signing_alg_values_supported?: Array<string>;

  /**
   * Whether only DPoP-bound tokens are accepted, when DPoP is enabled.
   */
  dpop_bound_access_tokens_required?: boolean;
};

/**
 * Canonicalizes an HTTP(S) protected resource URI by lowercasing scheme and host, stripping default
 * ports via `URL.origin`, removing trailing slashes from the pathname, and preserving any query
 * string. Throws a `TypeError` when `raw` is not a valid absolute `http:` or `https:` URL.
 */
export const canonicalizeResourceUri = (raw: string): string => {
  const parsed = parseHttpResourceUrl(raw);
  const normalizedPath = normalizeResourcePath(parsed.pathname);
  return `${parsed.origin}${normalizedPath}${parsed.search}`;
};

/**
 * Builds the RFC 9728 OAuth 2.0 Protected Resource Metadata document for `config`, canonicalizing
 * `config.resource`. `scopes_supported` lists `requiredScopes` plus every scope declared with
 * `McpAuth.Scopes` or `McpAuth.toolkit`, and is omitted when there are none. Throws a `TypeError`
 * when `config.resource` is not a valid absolute URL or an annotation is invalid.
 */
export const buildProtectedResourceMetadata = (
  config: ProtectedResourceMetadataConfig,
): ProtectedResourceMetadata => {
  const metadata: MutableProtectedResourceMetadata = {
    resource: canonicalizeResourceUri(config.resource),
    authorization_servers: [config.authorizationServer],
    bearer_methods_supported: ['header'],
  };
  const { scopesSupported } = buildAuthPolicy(config);
  if (scopesSupported.length > 0) {
    metadata.scopes_supported = [...scopesSupported];
  }

  if (config.resourceName !== undefined) {
    metadata.resource_name = config.resourceName;
  }

  if (config.resourceDocumentation !== undefined) {
    metadata.resource_documentation = config.resourceDocumentation;
  }

  if (config.dpop !== undefined) {
    const dpop = resolveDPoPConfig(config.dpop);
    metadata.dpop_signing_alg_values_supported = [...dpop.algorithms];
    metadata.dpop_bound_access_tokens_required = dpop.required;
  }

  return metadata;
};

/**
 * Computes the canonical RFC 9728 §3.1 Protected Resource Metadata URL for `resourceUri`. Inserts
 * `/.well-known/oauth-protected-resource` between the origin and any non-root path component while
 * preserving any query string, throwing a `TypeError` when `resourceUri` is not a valid absolute
 * `http:` or `https:` URL.
 */
export const protectedResourceMetadataUrl = (resourceUri: string): string => {
  const parsed = parseHttpResourceUrl(resourceUri);
  const normalizedPath = normalizeResourcePath(parsed.pathname);
  return `${parsed.origin}${WELL_KNOWN_PROTECTED_RESOURCE_PATH}${normalizedPath}${parsed.search}`;
};

/**
 * Creates an Effect `HttpRouter` layer serving RFC 9728 Protected Resource Metadata at the
 * path-inserted endpoint `/.well-known/oauth-protected-resource<pathname>` (when `config.resource`
 * has a non-root path) and, by default, at the origin-wide `/.well-known/oauth-protected-resource`
 * alias, with `OPTIONS` preflight support, `Access-Control-Allow-Origin: *`, and public 5-minute
 * caching. Set `options.includeRootAlias` to `false` when mounting metadata for multiple non-root
 * MCP endpoints on the same router. Throws a `TypeError` when `config.resource` is not a valid
 * absolute `http:` or `https:` URL.
 */
export const protectedResourceMetadataRoutes = (
  config: ProtectedResourceMetadataConfig,
  options?: ProtectedResourceMetadataRoutesOptions,
): Layer.Layer<never, never, HttpRouter.HttpRouter> => {
  const metadata = buildProtectedResourceMetadata(config);
  const parsed = parseHttpResourceUrl(config.resource);
  const normalizedPath = normalizeResourcePath(parsed.pathname);
  const includeRootAlias = options?.includeRootAlias ?? true;
  const paths: Array<HttpRouter.PathInput> = [];
  if (normalizedPath.length === 0 || includeRootAlias) {
    paths.push(WELL_KNOWN_PROTECTED_RESOURCE_PATH);
  }

  if (normalizedPath.length > 0) {
    paths.push(toMetadataRoutePath(normalizedPath));
  }

  const metadataResponse = HttpServerResponse.jsonUnsafe(metadata).pipe(
    HttpServerResponse.setHeaders({
      'access-control-allow-origin': '*',
      'cache-control': METADATA_CACHE_CONTROL,
    }),
  );
  const preflightResponse = HttpServerResponse.empty({
    status: HTTP_NO_CONTENT,
    headers: {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': METADATA_CORS_ALLOWED_METHODS,
      'access-control-allow-headers': METADATA_CORS_ALLOWED_HEADERS,
      'cache-control': METADATA_CACHE_CONTROL,
    },
  });
  const routes = paths.flatMap((path) => [
    HttpRouter.route('GET', path, metadataResponse),
    HttpRouter.route('OPTIONS', path, preflightResponse),
  ]);
  return HttpRouter.addAll(routes);
};

/**
 * Parses `raw` as an absolute `http:` or `https:` URL with a serializable network origin, throwing
 * a `TypeError` for non-HTTP(S) schemes whose `URL.origin` would collapse to `"null"`.
 */
const parseHttpResourceUrl = (raw: string): URL => {
  const parsed = new URL(raw);
  if (!ALLOWED_RESOURCE_PROTOCOLS.has(parsed.protocol) || parsed.origin === 'null') {
    throw new TypeError(`Resource URI must use an http: or https: scheme: ${raw}`);
  }

  return parsed;
};

/**
 * Decodes percent-encoded URI characters in `pathname`, falling back to the raw string if an escape
 * sequence is malformed.
 */
const decodeResourcePath = (pathname: string): string => {
  try {
    return decodeURI(pathname);
  } catch {
    return pathname;
  }
};

/**
 * Converts a percent-encoded resource pathname into an Effect `HttpRouter` (`FindMyWay`) literal
 * route path by decoding URI escapes and escaping `:` and `*` route-pattern metacharacters.
 */
const toMetadataRoutePath = (normalizedPath: string): HttpRouter.PathInput => {
  const decoded = decodeResourcePath(normalizedPath);
  const escaped = decoded.replaceAll(':', '::').replaceAll('*', String.raw`:_star(\*)`);
  return `${WELL_KNOWN_PROTECTED_RESOURCE_PATH}${escaped}`;
};

/**
 * Strips trailing slashes from a URL pathname so root paths normalize to `""` and nested paths keep
 * their leading slash without a trailing slash.
 */
const normalizeResourcePath = (pathname: string): string =>
  pathname.replace(TRAILING_SLASHES_PATTERN, '');
