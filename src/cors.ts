import { Effect } from 'effect';
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http';

/**
 * HTTP status code returned for allowed browser CORS preflight requests.
 */
const HTTP_NO_CONTENT = 204;

/**
 * Default HTTP methods permitted by `mcpAuthCorsMiddleware`.
 */
const DEFAULT_CORS_ALLOWED_METHODS = 'GET, POST, DELETE, OPTIONS';

/**
 * Default request headers permitted by `mcpAuthCorsMiddleware`.
 */
const DEFAULT_CORS_ALLOWED_HEADERS = [
  'Authorization',
  'Content-Type',
  'Accept',
  'Mcp-Session-Id',
  'Mcp-Protocol-Version',
  'Mcp-Method',
  'Mcp-Name',
  'DPoP',
].join(', ');

/**
 * Response headers exposed to browser MCP clients so they can read RFC 9728 challenges and session
 * identifiers.
 */
const DEFAULT_CORS_EXPOSED_HEADERS = 'WWW-Authenticate, Mcp-Session-Id, DPoP-Nonce';

/**
 * Effect 4 `HttpRouter.Middleware` type returned by `mcpAuthCorsMiddleware`.
 */
export type McpAuthCorsMiddleware = HttpRouter.Middleware<{
  provides: never;
  handles: never;
  error: never;
  requires: never;
  layerError: never;
  layerRequires: never;
}>;

/**
 * Options for `mcpAuthCorsMiddleware`.
 */
export type McpAuthCorsOptions = {
  /**
   * Allowed browser origins. Omit or pass `['*']` to allow any origin with `*`.
   */
  readonly allowedOrigins?: ReadonlyArray<string> | undefined;

  /**
   * Optional custom `Access-Control-Allow-Methods` value.
   */
  readonly allowedMethods?: string | undefined;

  /**
   * Optional custom `Access-Control-Allow-Headers` value.
   */
  readonly allowedHeaders?: string | undefined;

  /**
   * Optional custom `Access-Control-Expose-Headers` value. Defaults to exposing `WWW-Authenticate`,
   * `Mcp-Session-Id`, and `DPoP-Nonce`.
   */
  readonly exposedHeaders?: string | undefined;
};

/**
 * Resolved CORS settings shared across every request handled by `mcpAuthCorsMiddleware`.
 */
type ResolvedCorsConfig = {
  /**
   * Whether any origin is allowed via `*`.
   */
  readonly allowAnyOrigin: boolean;

  /**
   * Explicit set of permitted origins when `allowAnyOrigin` is `false`.
   */
  readonly originAllowlist: ReadonlySet<string> | undefined;

  /**
   * Value emitted in `Access-Control-Allow-Methods`.
   */
  readonly allowedMethods: string;

  /**
   * Value emitted in `Access-Control-Allow-Headers`.
   */
  readonly allowedHeaders: string;

  /**
   * Value emitted in `Access-Control-Expose-Headers`.
   */
  readonly exposedHeaders: string;
};

/**
 * Creates a route-scoped CORS middleware suitable for OAuth-protected MCP HTTP endpoints. Answers
 * `OPTIONS` preflight requests with `204 No Content`, permits `Authorization` and MCP headers, and
 * exposes `WWW-Authenticate` so browser-based MCP clients can read RFC 9728 authentication
 * challenges. When mounting on Effect `McpServer.layerHttp` for browser clients, pass the same
 * trusted origins to `McpServer.layerHttp({ allowedOrigins })` so Effect's transport origin check
 * also permits cross-origin requests.
 */
export const mcpAuthCorsMiddleware = (options?: McpAuthCorsOptions): McpAuthCorsMiddleware => {
  const corsConfig = resolveCorsConfig(options);
  const middleware = HttpRouter.middleware((httpEffect) =>
    Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest;
      const varyHeader = corsConfig.allowAnyOrigin ? undefined : 'Origin';
      const corsOrigin = resolveCorsOrigin(
        request.headers['origin'],
        corsConfig.allowAnyOrigin,
        corsConfig.originAllowlist,
      );
      if (corsOrigin === undefined) {
        const response = yield* httpEffect;
        return varyHeader === undefined ? response : applyVaryHeader(response, varyHeader);
      }

      if (request.method === 'OPTIONS') {
        return makePreflightResponse(corsOrigin, corsConfig, varyHeader);
      }

      const response = yield* httpEffect;
      return applyResponseCorsHeaders(response, corsOrigin, corsConfig.exposedHeaders, varyHeader);
    }),
  );
  return middleware;
};

/**
 * Normalizes optional `McpAuthCorsOptions` with RFC 9728-friendly defaults.
 */
const resolveCorsConfig = (options?: McpAuthCorsOptions): ResolvedCorsConfig => {
  const allowedOrigins = options?.allowedOrigins;
  const allowAnyOrigin = allowedOrigins === undefined || allowedOrigins.includes('*');
  return {
    allowAnyOrigin,
    originAllowlist: allowAnyOrigin ? undefined : new Set(allowedOrigins),
    allowedMethods: options?.allowedMethods ?? DEFAULT_CORS_ALLOWED_METHODS,
    allowedHeaders: options?.allowedHeaders ?? DEFAULT_CORS_ALLOWED_HEADERS,
    exposedHeaders: options?.exposedHeaders ?? DEFAULT_CORS_EXPOSED_HEADERS,
  };
};

/**
 * Builds a `204 No Content` CORS preflight response for an allowed origin.
 */
const makePreflightResponse = (
  corsOrigin: string,
  corsConfig: ResolvedCorsConfig,
  varyHeader: string | undefined,
): HttpServerResponse.HttpServerResponse => {
  const preflight = HttpServerResponse.empty({
    status: HTTP_NO_CONTENT,
    headers: {
      'access-control-allow-origin': corsOrigin,
      'access-control-allow-methods': corsConfig.allowedMethods,
      'access-control-allow-headers': corsConfig.allowedHeaders,
      'access-control-expose-headers': corsConfig.exposedHeaders,
    },
  });
  return varyHeader === undefined
    ? preflight
    : HttpServerResponse.setHeader(preflight, 'vary', varyHeader);
};

/**
 * Attaches CORS allow-origin, expose-headers, and deduplicated `Vary` tokens to a non-preflight
 * HTTP response without overwriting existing `Vary` values.
 */
const applyResponseCorsHeaders = (
  response: HttpServerResponse.HttpServerResponse,
  corsOrigin: string,
  exposedHeaders: string,
  varyHeader: string | undefined,
): HttpServerResponse.HttpServerResponse => {
  const withCors = HttpServerResponse.setHeaders(response, {
    'access-control-allow-origin': corsOrigin,
    'access-control-expose-headers': exposedHeaders,
  });
  if (varyHeader === undefined) {
    return withCors;
  }

  return applyVaryHeader(withCors, varyHeader);
};

/**
 * Merges `varyHeader` into an HTTP response's `Vary` header without overwriting existing tokens.
 */
const applyVaryHeader = (
  response: HttpServerResponse.HttpServerResponse,
  varyHeader: string,
): HttpServerResponse.HttpServerResponse => {
  const mergedVary = appendVaryHeader(response.headers['vary'], varyHeader);
  return HttpServerResponse.setHeader(response, 'vary', mergedVary);
};

/**
 * Appends `token` to an existing comma-separated `Vary` header value when it is not already present
 * (matched case-insensitively).
 */
const appendVaryHeader = (existing: string | undefined, token: string): string => {
  if (existing === undefined || existing.trim().length === 0) {
    return token;
  }

  const entries = existing
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const target = token.toLowerCase();
  if (entries.some((entry) => entry.toLowerCase() === target)) {
    return entries.join(', ');
  }

  return [...entries, token].join(', ');
};

/**
 * Resolves the `Access-Control-Allow-Origin` header value for an incoming request `Origin`.
 */
const resolveCorsOrigin = (
  origin: string | undefined,
  allowAnyOrigin: boolean,
  originAllowlist: ReadonlySet<string> | undefined,
): string | undefined => {
  if (allowAnyOrigin) {
    return '*';
  }

  if (origin === undefined || originAllowlist === undefined || !originAllowlist.has(origin)) {
    return undefined;
  }

  return origin;
};
