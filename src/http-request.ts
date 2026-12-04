import type { HttpServerRequest } from 'effect/http';

import { Effect } from 'effect';
import { HttpServerResponse } from 'effect/http';

import type { JsonRpcOperation } from './auth-policy.ts';

import { extractJsonRpcOperations } from './auth-policy.ts';

/**
 * Authorization schemes accepted for access tokens, keyed by their lowercase name followed by a
 * space: RFC 6750 `Bearer` and RFC 9449 `DPoP`.
 */
const TOKEN_SCHEMES = [
  ['bearer ', 'Bearer'],
  ['dpop ', 'DPoP'],
] as const;

/**
 * HTTP status code returned when request headers contradict the JSON-RPC body.
 */
const HTTP_BAD_REQUEST = 400;

/**
 * HTTP status code returned when a dependency of token or proof verification is unavailable.
 */
const HTTP_SERVICE_UNAVAILABLE = 503;

/**
 * Cache-Control header value preventing intermediaries from caching auth or validation errors.
 */
const NO_STORE_CACHE_CONTROL = 'no-store';

/**
 * Pattern matching any character outside visible US-ASCII (`%x21-7E`), used to reject whitespace
 * and control characters inside Bearer credentials before invoking a token verifier.
 */
const INVALID_BEARER_TOKEN_CHAR_PATTERN = /[^\u0021-\u007e]/;

/**
 * Result of parsing an incoming HTTP `Authorization` header for an access token.
 */
export type AuthorizationHeaderParse =
  | { readonly kind: 'missing' }
  | { readonly kind: 'malformed' }
  | { readonly kind: 'token'; readonly scheme: 'Bearer' | 'DPoP'; readonly token: string };

/**
 * Strips any query string or fragment from `requestUrl` so logged request paths never echo query
 * secrets.
 */
export const safeRequestPath = (requestUrl: string): string => {
  const parsed = URL.parse(requestUrl, 'http://localhost');
  if (parsed !== null) {
    return parsed.pathname;
  }

  const queryIndex = requestUrl.indexOf('?');
  return queryIndex === -1 ? requestUrl : requestUrl.slice(0, queryIndex);
};

/**
 * Reads JSON-RPC operations from Effect's cached `request.json` body, returning an empty list when
 * the request body is not valid JSON so downstream MCP handlers emit their own JSON-RPC parse
 * error. An empty list never allows anonymous access.
 */
export const readJsonRpcOperations = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<ReadonlyArray<JsonRpcOperation>> =>
  Effect.map(Effect.result(request.json), (parsed) =>
    parsed._tag === 'Success' ? extractJsonRpcOperations(parsed.success) : [],
  );

/**
 * Parses an HTTP `Authorization` header value into a missing, malformed, or `Bearer` or `DPoP`
 * token result. The scheme name is matched case-insensitively. The `DPoP` scheme counts as
 * malformed unless `acceptDPoP` is set.
 */
export const parseAuthorizationHeader = (
  header: string | undefined,
  acceptDPoP: boolean,
): AuthorizationHeaderParse => {
  if (header === undefined) {
    return { kind: 'missing' };
  }

  const lowered = header.toLowerCase();
  const match = TOKEN_SCHEMES.find(([prefix]) => lowered.startsWith(prefix));
  if (match === undefined || (match[1] === 'DPoP' && !acceptDPoP)) {
    return { kind: 'malformed' };
  }

  const [prefix, scheme] = match;
  const token = header.slice(prefix.length).trim();
  if (token.length === 0 || INVALID_BEARER_TOKEN_CHAR_PATTERN.test(token)) {
    return { kind: 'malformed' };
  }

  return { kind: 'token', scheme, token };
};

/**
 * Builds a `400 Bad Request` JSON response when request routing headers contradict the JSON-RPC
 * body.
 */
export const badRequestResponse = (description: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe(
    {
      error: 'invalid_request',
      error_description: description,
    },
    { status: HTTP_BAD_REQUEST },
  ).pipe(HttpServerResponse.setHeader('cache-control', NO_STORE_CACHE_CONTROL));

/**
 * Builds a `503 Service Unavailable` JSON response when token or proof verification cannot reach a
 * dependency.
 */
export const serviceUnavailableResponse = (
  description: string,
): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe(
    {
      error: 'temporarily_unavailable',
      error_description: description,
    },
    { status: HTTP_SERVICE_UNAVAILABLE },
  ).pipe(HttpServerResponse.setHeader('cache-control', NO_STORE_CACHE_CONTROL));
