import { Effect } from 'effect';
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http';

import type { McpAuthLogger } from './logger.ts';
import type { McpPrincipalData } from './mcp-principal.ts';
import type { McpTokenErrorCode, McpTokenVerifier } from './token-verifier.ts';

import { emitAuthLog, stripUriQueryAndFragment } from './logger.ts';
import { McpPrincipal, missingScopes } from './mcp-principal.ts';
import { canonicalizeResourceUri, protectedResourceMetadataUrl } from './protected-resource.ts';
import {
  buildToolScopeMap,
  combineStepUpScopes,
  extractJsonRpcTargets,
  resolveOperationTargets,
  resolveRequiredScopes,
} from './scope-policy.ts';
import { makeJwtTokenVerifier } from './token-verifier.ts';
import { insufficientScopeResponse, unauthorizedResponse } from './www-authenticate.ts';

/**
 * Prefix of an RFC 6750 Bearer `Authorization` header (matched case-insensitively).
 */
const BEARER_PREFIX = 'bearer ';

/**
 * HTTP status code returned when `Mcp-Name` contradicts the JSON-RPC POST body target.
 */
const HTTP_BAD_REQUEST = 400;

/**
 * HTTP status code returned when remote JWKS retrieval or token introspection is unavailable.
 */
const HTTP_SERVICE_UNAVAILABLE = 503;

/**
 * Pattern matching any character outside visible US-ASCII (`%x21-7E`), used to reject whitespace
 * and control characters inside Bearer credentials before invoking a token verifier.
 */
const INVALID_BEARER_TOKEN_CHAR_PATTERN = /[^\u0021-\u007e]/;

/**
 * Cache-Control header value preventing intermediaries from caching auth or validation errors.
 */
const NO_STORE_CACHE_CONTROL = 'no-store';

/**
 * Configuration for authenticating an Effect `McpServer.layerHttp` endpoint with OAuth 2.1.
 */
export type McpAuthConfig = {
  /**
   * Canonical resource URI of the MCP endpoint (for example `https://mcp.example.com/mcp`).
   */
  readonly resource: string;

  /**
   * Optional human-readable resource name advertised in RFC 9728 metadata.
   */
  readonly resourceName?: string | undefined;

  /**
   * Optional documentation URL advertised in RFC 9728 metadata.
   */
  readonly resourceDocumentation?: string | undefined;

  /**
   * Issuer URL of the OAuth 2.1 / OIDC Authorization Server protecting this MCP server.
   */
  readonly authorizationServer: string;

  /**
   * Optional explicit JWKS URL. Defaults to `${authorizationServer.replace(/\/+$/, '')}/jwks`.
   */
  readonly jwksUri?: string | undefined;

  /**
   * Full list of OAuth 2.1 scopes supported by this MCP server.
   */
  readonly scopesSupported: ReadonlyArray<string>;

  /**
   * Base OAuth 2.1 scopes required on every authenticated MCP request.
   */
  readonly requiredScopes?: ReadonlyArray<string> | undefined;

  /**
   * Additional per-tool, per-prompt, or per-resource scopes keyed by operation target name or URI.
   * Enforced across all MCP protocol versions via both `Mcp-Name` headers and JSON-RPC POST
   * bodies.
   */
  readonly toolScopes?: Readonly<Record<string, ReadonlyArray<string>>> | undefined;

  /**
   * Optional custom token verifier replacing the default `makeJwtTokenVerifier`.
   */
  readonly verifier?: McpTokenVerifier | undefined;

  /**
   * Optional token introspection hook passed through to the default JWT verifier.
   */
  readonly introspect?: ((token: string) => Effect.Effect<boolean>) | undefined;

  /**
   * Optional logger instance receiving structured authentication and authorization events. Falls
   * back to `McpAuthLoggerService` in the fiber context and then Effect's ambient logger.
   */
  readonly logger?: McpAuthLogger | undefined;
};

/**
 * Effect 4 `HttpRouter.Middleware` type returned by `makeMcpAuthMiddleware`, providing
 * `McpPrincipal` into request-scoped MCP handlers.
 */
export type McpAuthMiddleware = HttpRouter.Middleware<{
  provides: McpPrincipal;
  handles: never;
  error: never;
  requires: never;
  layerError: never;
  layerRequires: never;
}>;

/**
 * Result of parsing an incoming HTTP `Authorization` header for a Bearer token.
 */
type BearerHeaderParse =
  | { readonly kind: 'missing' }
  | { readonly kind: 'malformed' }
  | { readonly kind: 'token'; readonly token: string };

/**
 * Result of authenticating and authorizing an incoming MCP HTTP request.
 */
type RequestAuthOutcome =
  | { readonly ok: true; readonly principal: McpPrincipalData }
  | { readonly ok: false; readonly response: HttpServerResponse.HttpServerResponse };

/**
 * Precomputed auth runtime state shared across every request handled by `makeMcpAuthMiddleware`.
 */
type ResolvedAuthContext = {
  /**
   * Canonical MCP resource URI attached to structured auth log events.
   */
  readonly resource: string;

  /**
   * Base OAuth 2.1 scopes required on every authenticated request.
   */
  readonly baseScopes: ReadonlyArray<string>;

  /**
   * Prototype-safe map of per-target additional OAuth 2.1 scopes.
   */
  readonly toolScopeMap: ReadonlyMap<string, ReadonlyArray<string>>;

  /**
   * Canonical RFC 9728 Protected Resource Metadata URL advertised in challenges.
   */
  readonly metadataUrl: string;

  /**
   * Access token verification function.
   */
  readonly verifyToken: McpTokenVerifier;

  /**
   * Optional explicit logger instance passed on `McpAuthConfig`.
   */
  readonly logger: McpAuthLogger | undefined;
};

/**
 * Creates a route-scoped Effect 4 `HttpRouter.middleware` that authenticates incoming MCP HTTP
 * requests using OAuth 2.1 Bearer access tokens, enforces base and per-operation scopes across all
 * MCP protocol versions with RFC 9728 / MCP incremental scope `WWW-Authenticate` challenges, and
 * provides `McpPrincipal` into the request context for `McpServer.layerHttp` tools and resources.
 * Throws a `TypeError` when `config.resource` (or default JWKS URL) is not a valid absolute URL.
 */
export const makeMcpAuthMiddleware = (config: McpAuthConfig): McpAuthMiddleware => {
  const canonicalResource = canonicalizeResourceUri(config.resource);
  const metadataUrl = protectedResourceMetadataUrl(canonicalResource);
  const toolScopeMap = buildToolScopeMap(config.toolScopes);
  const baseScopes = config.requiredScopes ?? [];
  const verifyToken =
    config.verifier ??
    makeJwtTokenVerifier({
      issuer: config.authorizationServer,
      audience: canonicalResource,
      jwksUri: config.jwksUri,
      introspect: config.introspect,
      logger: config.logger,
    });
  const authContext: ResolvedAuthContext = {
    resource: stripUriQueryAndFragment(canonicalResource),
    baseScopes,
    toolScopeMap,
    metadataUrl,
    verifyToken,
    logger: config.logger,
  };
  const middleware = HttpRouter.middleware<{ provides: McpPrincipal }>()((httpEffect) =>
    Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest;
      const outcome = yield* authenticateRequest(request, authContext);
      if (!outcome.ok) {
        return outcome.response;
      }

      return yield* Effect.provideService(httpEffect, McpPrincipal, outcome.principal);
    }),
  );
  return middleware;
};

/**
 * Runs Bearer header parsing, token verification, and base/per-operation scope enforcement for one
 * MCP HTTP request.
 */
const authenticateRequest = (
  request: HttpServerRequest.HttpServerRequest,
  context: ResolvedAuthContext,
): Effect.Effect<RequestAuthOutcome> =>
  Effect.gen(function* () {
    const path = safeRequestPath(request.url);
    const parsedHeader = parseBearerHeader(request.headers['authorization']);
    if (parsedHeader.kind !== 'token') {
      const event =
        parsedHeader.kind === 'missing' ? 'mcp.auth.missing_token' : 'mcp.auth.malformed_header';
      const level = parsedHeader.kind === 'missing' ? 'debug' : 'warn';
      yield* emitAuthLog(context.logger, level, event, {
        resource: context.resource,
        method: request.method,
        path,
      });
      return { ok: false, response: bearerHeaderErrorResponse(parsedHeader, context.metadataUrl) };
    }

    const verified = yield* Effect.result(context.verifyToken(parsedHeader.token));
    if (verified._tag === 'Failure') {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.token_invalid', {
        resource: context.resource,
        method: request.method,
        path,
        code: verified.failure.code,
        reason: verified.failure.reason,
      });
      return {
        ok: false,
        response: verificationFailureResponse(verified.failure, context.metadataUrl),
      };
    }

    return yield* authorizeRequestScopes(verified.success, request, path, context);
  });

/**
 * Builds the `401 Unauthorized` response for a missing or malformed `Authorization` header.
 */
const bearerHeaderErrorResponse = (
  parsed: { readonly kind: 'missing' } | { readonly kind: 'malformed' },
  metadataUrl: string,
): HttpServerResponse.HttpServerResponse => {
  if (parsed.kind === 'missing') {
    return unauthorizedResponse({ resourceMetadataUrl: metadataUrl });
  }

  return unauthorizedResponse({
    resourceMetadataUrl: metadataUrl,
    error: 'invalid_token',
    errorDescription: 'Malformed Authorization header.',
  });
};

/**
 * Checks base and per-operation (`Mcp-Name` header and JSON-RPC POST body) scopes against
 * `principal`, returning `400 Bad Request` on header/body mismatch or `403` when any required scope
 * is missing.
 */
const authorizeRequestScopes = (
  principal: McpPrincipalData,
  request: HttpServerRequest.HttpServerRequest,
  path: string,
  context: ResolvedAuthContext,
): Effect.Effect<RequestAuthOutcome> =>
  Effect.gen(function* () {
    const bodyTargets =
      request.method === 'POST' &&
      (context.toolScopeMap.size > 0 || request.headers['mcp-name'] !== undefined)
        ? yield* readJsonRpcTargets(request)
        : [];
    const targetResolution = resolveOperationTargets(request.headers['mcp-name'], bodyTargets);
    if (!targetResolution.ok) {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.header_target_mismatch', {
        resource: context.resource,
        method: request.method,
        path,
        subject: principal.subject,
        clientId: principal.clientId,
        reason: targetResolution.reason,
      });
      return {
        ok: false,
        response: badRequestResponse(targetResolution.reason),
      };
    }

    const logTargets = targetResolution.targets.map(stripUriQueryAndFragment);
    const requiredScopes = resolveRequiredScopes(
      context.baseScopes,
      context.toolScopeMap,
      targetResolution.targets,
    );
    const missing = missingScopes(principal, requiredScopes);
    if (missing.length > 0) {
      const challengeScopes = combineStepUpScopes(principal, requiredScopes);
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.insufficient_scope', {
        resource: context.resource,
        method: request.method,
        path,
        subject: principal.subject,
        clientId: principal.clientId,
        targets: logTargets,
        missingScopes: missing,
        requiredScopes,
      });
      return {
        ok: false,
        response: insufficientScopeResponse({
          resourceMetadataUrl: context.metadataUrl,
          scope: challengeScopes,
        }),
      };
    }

    yield* emitAuthLog(context.logger, 'debug', 'mcp.auth.authenticated', {
      resource: context.resource,
      method: request.method,
      path,
      subject: principal.subject,
      clientId: principal.clientId,
      jti: principal.jti ?? undefined,
      scopes: principal.scopes,
      targets: logTargets,
    });
    return { ok: true, principal };
  });

/**
 * Strips any query string or fragment from `requestUrl` so logged request paths never echo query
 * secrets.
 */
const safeRequestPath = (requestUrl: string): string => {
  const parsed = URL.parse(requestUrl, 'http://localhost');
  if (parsed !== null) {
    return parsed.pathname;
  }

  const queryIndex = requestUrl.indexOf('?');
  return queryIndex === -1 ? requestUrl : requestUrl.slice(0, queryIndex);
};

/**
 * Reads operation targets from Effect's cached `request.json` body, returning an empty list when
 * the request body is not valid JSON so downstream MCP handlers emit their own JSON-RPC parse
 * error.
 */
const readJsonRpcTargets = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<ReadonlyArray<string>> =>
  Effect.map(Effect.result(request.json), (parsed) =>
    parsed._tag === 'Success' ? extractJsonRpcTargets(parsed.success) : [],
  );

/**
 * Builds a `400 Bad Request` JSON response when request routing headers contradict the JSON-RPC
 * body.
 */
const badRequestResponse = (description: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe(
    {
      error: 'invalid_request',
      error_description: description,
    },
    { status: HTTP_BAD_REQUEST },
  ).pipe(HttpServerResponse.setHeader('cache-control', NO_STORE_CACHE_CONTROL));

/**
 * Maps a token verification error to its corresponding `401`, `403`, or `503` HTTP response.
 */
const verificationFailureResponse = (
  failure: {
    readonly code: McpTokenErrorCode;
    readonly reason: string;
    readonly requiredScopes?: ReadonlyArray<string> | undefined;
  },
  metadataUrl: string,
): HttpServerResponse.HttpServerResponse => {
  if (failure.code === 'temporarily_unavailable') {
    return serviceUnavailableResponse(failure.reason);
  }

  if (failure.code === 'missing_token') {
    return unauthorizedResponse({ resourceMetadataUrl: metadataUrl });
  }

  if (failure.code === 'insufficient_scope') {
    return insufficientScopeResponse({
      resourceMetadataUrl: metadataUrl,
      scope: failure.requiredScopes ?? [],
      errorDescription: failure.reason,
    });
  }

  return unauthorizedResponse({
    resourceMetadataUrl: metadataUrl,
    error: 'invalid_token',
    errorDescription: failure.reason,
  });
};

/**
 * Builds a `503 Service Unavailable` JSON response when token verification cannot reach its
 * upstream JWKS or introspection dependency.
 */
const serviceUnavailableResponse = (description: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe(
    {
      error: 'temporarily_unavailable',
      error_description: description,
    },
    { status: HTTP_SERVICE_UNAVAILABLE },
  ).pipe(HttpServerResponse.setHeader('cache-control', NO_STORE_CACHE_CONTROL));

/**
 * Parses an HTTP `Authorization` header value into a missing, malformed, or Bearer token result.
 */
const parseBearerHeader = (header: string | undefined): BearerHeaderParse => {
  if (header === undefined) {
    return { kind: 'missing' };
  }

  if (!header.toLowerCase().startsWith(BEARER_PREFIX)) {
    return { kind: 'malformed' };
  }

  const token = header.slice(BEARER_PREFIX.length).trim();
  if (token.length === 0 || INVALID_BEARER_TOKEN_CHAR_PATTERN.test(token)) {
    return { kind: 'malformed' };
  }

  return { kind: 'token', token };
};
