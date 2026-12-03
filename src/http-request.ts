import type { HttpServerRequest } from 'effect/http';

import { Effect } from 'effect';

import type { JsonRpcOperation } from './auth-policy.ts';

import { extractJsonRpcOperations } from './auth-policy.ts';

/**
 * Prefix of an RFC 6750 Bearer `Authorization` header (matched case-insensitively).
 */
const BEARER_PREFIX = 'bearer ';

/**
 * Pattern matching any character outside visible US-ASCII (`%x21-7E`), used to reject whitespace
 * and control characters inside Bearer credentials before invoking a token verifier.
 */
const INVALID_BEARER_TOKEN_CHAR_PATTERN = /[^\u0021-\u007e]/;

/**
 * Result of parsing an incoming HTTP `Authorization` header for a Bearer token.
 */
export type BearerHeaderParse =
  | { readonly kind: 'missing' }
  | { readonly kind: 'malformed' }
  | { readonly kind: 'token'; readonly token: string };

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
 * Parses an HTTP `Authorization` header value into a missing, malformed, or Bearer token result.
 */
export const parseBearerHeader = (header: string | undefined): BearerHeaderParse => {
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
