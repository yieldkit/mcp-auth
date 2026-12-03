import { Clock, Effect, Option } from 'effect';
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http';

import type { AuthPolicy, RequestRequirements } from './auth-policy.ts';
import type { McpAuthLogger } from './logger.ts';
import type { McpPrincipalData } from './mcp-principal.ts';
import type { McpTokenErrorCode, McpTokenVerifier } from './token-verifier.ts';
import type { ToolkitEntry } from './tool-annotations.ts';

import {
  buildAuthPolicy,
  resolveOperationTargets,
  resolveRequestRequirements,
} from './auth-policy.ts';
import { parseBearerHeader, readJsonRpcOperations, safeRequestPath } from './http-request.ts';
import { emitAuthLog, stripUriQueryAndFragment } from './logger.ts';
import { McpOptionalPrincipal, missingScopes } from './mcp-principal.ts';
import { canonicalizeResourceUri, protectedResourceMetadataUrl } from './protected-resource.ts';
import { combineStepUpScopes, mergeStepUps, satisfiesStepUp } from './step-up.ts';
import { makeJwtTokenVerifier } from './token-verifier.ts';
import {
  insufficientScopeResponse,
  insufficientUserAuthenticationResponse,
  unauthorizedResponse,
} from './www-authenticate.ts';

/**
 * HTTP status code returned when `Mcp-Name` contradicts the JSON-RPC POST body target, or a
 * `tools/call` addresses a tool without an auth rule.
 */
const HTTP_BAD_REQUEST = 400;

/**
 * HTTP status code returned when remote JWKS retrieval or token introspection is unavailable.
 */
const HTTP_SERVICE_UNAVAILABLE = 503;

/**
 * Cache-Control header value preventing intermediaries from caching auth or validation errors.
 */
const NO_STORE_CACHE_CONTROL = 'no-store';

/**
 * Milliseconds per second, used to compare `auth_time` with the current time.
 */
const MS_PER_SECOND = 1000;

/**
 * Configuration for authenticating an Effect `McpServer.layerHttp` endpoint with OAuth 2.1. Pass
 * the same object to `protectedResourceMetadataRoutes` so the advertised scopes match the enforced
 * ones.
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
   * Every toolkit registered on the MCP server, plain or wrapped with `McpAuth.toolkit` to apply
   * rules to all of its tools. Each tool's auth rule comes from its `McpAuth` annotations
   * (`McpAuth.Public`, `McpAuth.Scopes`, `McpAuth.StepUp`) combined with its toolkit's rules. A
   * `tools/call` for a tool that is not in one of these toolkits is rejected with `400 Bad
   * Request`.
   */
  readonly toolkits: ReadonlyArray<ToolkitEntry>;

  /**
   * Base OAuth 2.1 scopes required on every authenticated MCP request, including resource reads and
   * prompts. Calls to public tools do not need them.
   */
  readonly requiredScopes?: ReadonlyArray<string> | undefined;

  /**
   * Scopes advertised in RFC 9728 `scopes_supported` without being required by any tool, such as
   * `offline_access`. Never enforced.
   */
  readonly additionalScopesSupported?: ReadonlyArray<string> | undefined;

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
 * `McpOptionalPrincipal` into request-scoped MCP handlers.
 */
export type McpAuthMiddleware = HttpRouter.Middleware<{
  provides: McpOptionalPrincipal;
  handles: never;
  error: never;
  requires: never;
  layerError: never;
  layerRequires: never;
}>;

/**
 * Result of authenticating and authorizing an incoming MCP HTTP request. `principal` is `undefined`
 * for an anonymous call to public tools.
 */
type RequestAuthOutcome =
  | { readonly ok: true; readonly principal: McpPrincipalData | undefined }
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
   * Authorization rules built from the toolkits' `McpAuth` annotations.
   */
  readonly policy: AuthPolicy;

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
 * Request facts shared by the authorization steps of one MCP HTTP request.
 */
type RequestFacts = {
  /**
   * HTTP method of the request.
   */
  readonly method: string;

  /**
   * Request path without query string, for logs.
   */
  readonly path: string;

  /**
   * Operation targets without query strings, for logs.
   */
  readonly targets: ReadonlyArray<string>;

  /**
   * What the request needs, derived from the tool rules.
   */
  readonly requirements: RequestRequirements;
};

/**
 * Creates a route-scoped Effect 4 `HttpRouter.middleware` that authenticates incoming MCP HTTP
 * requests with OAuth 2.1 Bearer access tokens and enforces the auth rules declared on each tool
 * with `McpAuth.Public`, `McpAuth.Scopes`, and `McpAuth.StepUp`. Missing or insufficient
 * credentials receive RFC 9728 / RFC 6750 / RFC 9470 `WWW-Authenticate` challenges.
 *
 * Provides `McpOptionalPrincipal` to `McpServer.layerHttp` handlers: the verified caller, or
 * `Option.none()` on an anonymous call to a public tool. Attach `McpAuth.authenticated` to
 * protected toolkits to turn it into `McpPrincipal`. Throws a `TypeError` when `config.resource`
 * (or the default JWKS URL) is not a valid absolute URL, or when an annotation is contradictory or
 * malformed.
 */
export const makeMcpAuthMiddleware = (config: McpAuthConfig): McpAuthMiddleware => {
  const canonicalResource = canonicalizeResourceUri(config.resource);
  const metadataUrl = protectedResourceMetadataUrl(canonicalResource);
  const policy = buildAuthPolicy(config);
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
    policy,
    metadataUrl,
    verifyToken,
    logger: config.logger,
  };
  const middleware = HttpRouter.middleware<{ provides: McpOptionalPrincipal }>()((httpEffect) =>
    Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest;
      const outcome = yield* authenticateRequest(request, authContext);
      if (!outcome.ok) {
        return outcome.response;
      }

      const caller =
        outcome.principal === undefined ? Option.none() : Option.some(outcome.principal);
      return yield* Effect.provideService(httpEffect, McpOptionalPrincipal, caller);
    }),
  );
  return middleware;
};

/**
 * Runs JSON-RPC target resolution, Bearer header parsing, token verification, and tool rule
 * enforcement for one MCP HTTP request.
 */
const authenticateRequest = (
  request: HttpServerRequest.HttpServerRequest,
  context: ResolvedAuthContext,
): Effect.Effect<RequestAuthOutcome> =>
  Effect.gen(function* () {
    const path = safeRequestPath(request.url);
    const parsedHeader = parseBearerHeader(request.headers['authorization']);
    if (parsedHeader.kind === 'malformed') {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.malformed_header', {
        resource: context.resource,
        method: request.method,
        path,
      });
      return {
        ok: false,
        response: unauthorizedResponse({
          resourceMetadataUrl: context.metadataUrl,
          error: 'invalid_token',
          errorDescription: 'Malformed Authorization header.',
        }),
      };
    }

    const operations = request.method === 'POST' ? yield* readJsonRpcOperations(request) : [];
    const bodyTargets = operations.flatMap((operation) =>
      operation.target === undefined ? [] : [operation.target],
    );
    const targetResolution = resolveOperationTargets(request.headers['mcp-name'], bodyTargets);
    if (!targetResolution.ok) {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.header_target_mismatch', {
        resource: context.resource,
        method: request.method,
        path,
        reason: targetResolution.reason,
      });
      return { ok: false, response: badRequestResponse(targetResolution.reason) };
    }

    const facts: RequestFacts = {
      method: request.method,
      path,
      targets: targetResolution.targets.map(stripUriQueryAndFragment),
      requirements: resolveRequestRequirements(context.policy, operations),
    };
    // DELETE ends a legacy session. When anonymous callers may open sessions they must be able to
    // close them, and the session id itself is the credential Effect checks.
    const anonymousAllowed =
      (facts.requirements.kind === 'requirements' && facts.requirements.anonymousAllowed) ||
      (request.method === 'DELETE' && context.policy.allowsAnonymous);
    if (parsedHeader.kind === 'missing' && anonymousAllowed) {
      yield* emitAuthLog(context.logger, 'debug', 'mcp.auth.anonymous', {
        resource: context.resource,
        method: facts.method,
        path,
        targets: facts.targets,
      });
      return { ok: true, principal: undefined };
    }

    if (parsedHeader.kind === 'missing') {
      yield* emitAuthLog(context.logger, 'debug', 'mcp.auth.missing_token', {
        resource: context.resource,
        method: request.method,
        path,
      });
      return {
        ok: false,
        response: unauthorizedResponse({
          resourceMetadataUrl: context.metadataUrl,
          scope: facts.requirements.kind === 'requirements' ? facts.requirements.scopes : undefined,
        }),
      };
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

    return yield* authorizePrincipal(verified.success, facts, context);
  });

/**
 * Enforces the request's tool rules against a verified `principal`: rejects unknown tools with
 * `400`, lets public-only requests through, then checks RFC 9470 step-up (`401`) and scopes
 * (`403`).
 */
const authorizePrincipal = (
  principal: McpPrincipalData,
  facts: RequestFacts,
  context: ResolvedAuthContext,
): Effect.Effect<RequestAuthOutcome> =>
  Effect.gen(function* () {
    const callerFields = {
      resource: context.resource,
      method: facts.method,
      path: facts.path,
      subject: principal.subject,
      clientId: principal.clientId,
      targets: facts.targets,
    };
    const requirements = facts.requirements;
    if (requirements.kind === 'unknown_tool') {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.unknown_tool', {
        ...callerFields,
        tool:
          requirements.tool === undefined ? undefined : stripUriQueryAndFragment(requirements.tool),
      });
      return { ok: false, response: badRequestResponse('Unknown tool.') };
    }

    if (requirements.anonymousAllowed) {
      yield* emitAuthLog(context.logger, 'debug', 'mcp.auth.authenticated', {
        ...callerFields,
        jti: principal.jti ?? undefined,
        scopes: principal.scopes,
      });
      return { ok: true, principal };
    }

    const missing = missingScopes(principal, requirements.scopes);
    const nowSeconds = Math.floor((yield* Clock.currentTimeMillis) / MS_PER_SECOND);
    const stepUpMet = requirements.stepUps.every((stepUp) =>
      satisfiesStepUp(principal, stepUp, nowSeconds),
    );
    if (!stepUpMet) {
      // The new token must satisfy every step-up of the request, not only the failing ones.
      const challenge = mergeStepUps(requirements.stepUps);
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.insufficient_user_authentication', {
        ...callerFields,
        acrValues: challenge.acrValues,
        maxAge: challenge.maxAge,
      });
      return {
        ok: false,
        response: insufficientUserAuthenticationResponse({
          resourceMetadataUrl: context.metadataUrl,
          acrValues: challenge.acrValues,
          maxAge: challenge.maxAge,
          scope:
            missing.length > 0 ? combineStepUpScopes(principal, requirements.scopes) : undefined,
        }),
      };
    }

    if (missing.length > 0) {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.insufficient_scope', {
        ...callerFields,
        missingScopes: missing,
        requiredScopes: requirements.scopes,
      });
      return {
        ok: false,
        response: insufficientScopeResponse({
          resourceMetadataUrl: context.metadataUrl,
          scope: combineStepUpScopes(principal, requirements.scopes),
        }),
      };
    }

    yield* emitAuthLog(context.logger, 'debug', 'mcp.auth.authenticated', {
      ...callerFields,
      jti: principal.jti ?? undefined,
      scopes: principal.scopes,
    });
    return { ok: true, principal };
  });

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
