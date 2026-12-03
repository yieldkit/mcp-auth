import { HttpServerResponse } from 'effect/http';

/**
 * HTTP status returned when Bearer authentication is missing or invalid.
 */
const HTTP_UNAUTHORIZED = 401;

/**
 * HTTP status returned when the Bearer token lacks one or more required scopes.
 */
const HTTP_FORBIDDEN = 403;

/**
 * Minimum printable US-ASCII code point (`0x20`, space) permitted inside quoted HTTP headers.
 */
const ASCII_PRINTABLE_MIN = 0x20;

/**
 * Maximum printable US-ASCII code point (`0x7E`, `~`) permitted inside quoted HTTP headers.
 */
const ASCII_PRINTABLE_MAX = 0x7e;

/**
 * US-ASCII DEL control character (`0x7F`) sanitized to a space inside quoted HTTP headers.
 */
const ASCII_DEL = 0x7f;

/**
 * Cache-Control directive preventing intermediaries from caching authentication error responses.
 */
const NO_STORE_CACHE_CONTROL = 'no-store';

/**
 * Default JSON `error_description` included in `401 Unauthorized` responses.
 */
const DEFAULT_UNAUTHORIZED_DESCRIPTION = 'Authentication required.';

/**
 * Default JSON `error_description` included in `403 Forbidden` responses.
 */
const DEFAULT_INSUFFICIENT_SCOPE_DESCRIPTION = 'Insufficient scope for this operation.';

/**
 * Default JSON `error_description` included in RFC 9470 step-up `401 Unauthorized` responses.
 */
const DEFAULT_INSUFFICIENT_USER_AUTHENTICATION_DESCRIPTION =
  'A stronger or more recent authentication is required for this operation.';

/**
 * OAuth 2.1 / RFC 6750 / RFC 9470 error codes emitted in Bearer `WWW-Authenticate` challenges.
 */
export type BearerChallengeErrorCode =
  | 'invalid_token'
  | 'insufficient_scope'
  | 'insufficient_user_authentication';

/**
 * Parameters used to format an RFC 9728 §5.1 / RFC 6750 / MCP `WWW-Authenticate` header.
 */
export type BearerChallengeOptions = {
  /**
   * Canonical RFC 9728 Protected Resource Metadata URL advertised via `resource_metadata`.
   */
  readonly resourceMetadataUrl: string;

  /**
   * Optional error code (`invalid_token`, `insufficient_scope`, or RFC 9470
   * `insufficient_user_authentication`). Omit for missing credentials so clients discover the
   * authorization server without treating the absence as a malformed token.
   */
  readonly error?: BearerChallengeErrorCode | undefined;

  /**
   * Optional human-readable error description included as `error_description`.
   */
  readonly errorDescription?: string | undefined;

  /**
   * Optional list of required OAuth 2.1 scopes serialized as a space-delimited `scope` parameter.
   */
  readonly scope?: ReadonlyArray<string> | undefined;

  /**
   * Optional RFC 9470 Authentication Context Class References serialized as a space-delimited
   * `acr_values` parameter.
   */
  readonly acrValues?: ReadonlyArray<string> | undefined;

  /**
   * Optional RFC 9470 maximum authentication age in seconds serialized as `max_age`.
   */
  readonly maxAge?: number | undefined;
};

/**
 * Options for building a `401 Unauthorized` response with a Bearer `WWW-Authenticate` challenge.
 */
export type UnauthorizedResponseOptions = {
  /**
   * Canonical RFC 9728 Protected Resource Metadata URL advertised in `WWW-Authenticate`.
   */
  readonly resourceMetadataUrl: string;

  /**
   * Optional RFC 6750 error code (`invalid_token`). Omit when no Bearer token was presented.
   */
  readonly error?: 'invalid_token' | undefined;

  /**
   * Optional human-readable reason echoed in the JSON error body and `WWW-Authenticate` header.
   */
  readonly errorDescription?: string | undefined;

  /**
   * Optional scope hint advertised in `WWW-Authenticate`.
   */
  readonly scope?: ReadonlyArray<string> | undefined;
};

/**
 * Options for building a `403 Forbidden` response for missing OAuth 2.1 scopes.
 */
export type InsufficientScopeResponseOptions = {
  /**
   * Canonical RFC 9728 Protected Resource Metadata URL advertised in `WWW-Authenticate`.
   */
  readonly resourceMetadataUrl: string;

  /**
   * Space-joined OAuth 2.1 scopes the client should request to satisfy the operation.
   */
  readonly scope: ReadonlyArray<string>;

  /**
   * Optional human-readable reason echoed in the JSON error body and `WWW-Authenticate` header.
   */
  readonly errorDescription?: string | undefined;
};

/**
 * Options for building an RFC 9470 step-up `401 Unauthorized` response.
 */
export type InsufficientUserAuthenticationResponseOptions = {
  /**
   * Canonical RFC 9728 Protected Resource Metadata URL advertised in `WWW-Authenticate`.
   */
  readonly resourceMetadataUrl: string;

  /**
   * Acceptable Authentication Context Class References the client should request.
   */
  readonly acrValues?: ReadonlyArray<string> | undefined;

  /**
   * Maximum authentication age in seconds the client should request.
   */
  readonly maxAge?: number | undefined;

  /**
   * Optional scopes the client should request in the same authorization request.
   */
  readonly scope?: ReadonlyArray<string> | undefined;

  /**
   * Optional human-readable reason echoed in the JSON error body and `WWW-Authenticate` header.
   */
  readonly errorDescription?: string | undefined;
};

/**
 * Formats an RFC 9728 §5.1 / RFC 6750 / MCP `WWW-Authenticate` Bearer challenge header value,
 * sanitizing every quoted parameter to printable US-ASCII (`%x20-7E`) and escaping backslashes and
 * double quotes. Throws a `RangeError` when `maxAge` is not a non-negative integer.
 */
export const formatBearerChallenge = (options: BearerChallengeOptions): string => {
  const params: Array<string> = [];
  if (options.error !== undefined) {
    params.push(`error="${escapeQuotedString(options.error)}"`);
  }

  if (options.errorDescription !== undefined) {
    params.push(`error_description="${escapeQuotedString(options.errorDescription)}"`);
  }

  const normalizedScopes = options.scope?.filter((scope) => scope.length > 0) ?? [];
  if (normalizedScopes.length > 0) {
    params.push(`scope="${escapeQuotedString(normalizedScopes.join(' '))}"`);
  }

  const normalizedAcrValues = options.acrValues?.filter((acr) => acr.length > 0) ?? [];
  if (normalizedAcrValues.length > 0) {
    params.push(`acr_values="${escapeQuotedString(normalizedAcrValues.join(' '))}"`);
  }

  if (options.maxAge !== undefined) {
    params.push(`max_age="${String(validateMaxAge(options.maxAge))}"`);
  }

  params.push(`resource_metadata="${escapeQuotedString(options.resourceMetadataUrl)}"`);
  return `Bearer ${params.join(', ')}`;
};

/**
 * Builds a `401 Unauthorized` JSON response with `WWW-Authenticate` and `Cache-Control: no-store`.
 */
export const unauthorizedResponse = (
  options: UnauthorizedResponseOptions,
): HttpServerResponse.HttpServerResponse => {
  const challenge = formatBearerChallenge({
    resourceMetadataUrl: options.resourceMetadataUrl,
    error: options.error,
    errorDescription: options.errorDescription,
    scope: options.scope,
  });
  const body = {
    error: options.error ?? 'unauthorized',
    error_description: options.errorDescription ?? DEFAULT_UNAUTHORIZED_DESCRIPTION,
  };
  return HttpServerResponse.jsonUnsafe(body, { status: HTTP_UNAUTHORIZED }).pipe(
    HttpServerResponse.setHeaders({
      'www-authenticate': challenge,
      'cache-control': NO_STORE_CACHE_CONTROL,
    }),
  );
};

/**
 * Builds a `403 Forbidden` JSON response with a Bearer `insufficient_scope` challenge and
 * `Cache-Control: no-store`.
 */
export const insufficientScopeResponse = (
  options: InsufficientScopeResponseOptions,
): HttpServerResponse.HttpServerResponse => {
  const challenge = formatBearerChallenge({
    resourceMetadataUrl: options.resourceMetadataUrl,
    error: 'insufficient_scope',
    errorDescription: options.errorDescription,
    scope: options.scope,
  });
  const body = {
    error: 'insufficient_scope',
    error_description: options.errorDescription ?? DEFAULT_INSUFFICIENT_SCOPE_DESCRIPTION,
    scope: options.scope.join(' '),
  };
  return HttpServerResponse.jsonUnsafe(body, { status: HTTP_FORBIDDEN }).pipe(
    HttpServerResponse.setHeaders({
      'www-authenticate': challenge,
      'cache-control': NO_STORE_CACHE_CONTROL,
    }),
  );
};

/**
 * Builds an RFC 9470 `401 Unauthorized` JSON response with a Bearer
 * `insufficient_user_authentication` challenge carrying `acr_values` and `max_age`, and
 * `Cache-Control: no-store`. Throws a `RangeError` when `maxAge` is not a non-negative integer.
 */
export const insufficientUserAuthenticationResponse = (
  options: InsufficientUserAuthenticationResponseOptions,
): HttpServerResponse.HttpServerResponse => {
  const errorDescription =
    options.errorDescription ?? DEFAULT_INSUFFICIENT_USER_AUTHENTICATION_DESCRIPTION;
  const challenge = formatBearerChallenge({
    resourceMetadataUrl: options.resourceMetadataUrl,
    error: 'insufficient_user_authentication',
    errorDescription,
    scope: options.scope,
    acrValues: options.acrValues,
    maxAge: options.maxAge,
  });
  const acrValues = options.acrValues?.filter((acr) => acr.length > 0) ?? [];
  const body = {
    error: 'insufficient_user_authentication',
    error_description: errorDescription,
    acr_values: acrValues.length > 0 ? acrValues.join(' ') : undefined,
    max_age: options.maxAge,
  };
  return HttpServerResponse.jsonUnsafe(body, { status: HTTP_UNAUTHORIZED }).pipe(
    HttpServerResponse.setHeaders({
      'www-authenticate': challenge,
      'cache-control': NO_STORE_CACHE_CONTROL,
    }),
  );
};

/**
 * Returns `maxAge` when it is a non-negative integer number of seconds, as RFC 9470 requires, and
 * throws a `RangeError` otherwise.
 */
const validateMaxAge = (maxAge: number): number => {
  if (!Number.isSafeInteger(maxAge) || maxAge < 0) {
    throw new RangeError(`max_age must be a non-negative integer, got ${String(maxAge)}.`);
  }

  return maxAge;
};

/**
 * Escapes a string for safe inclusion inside an RFC 9110 §5.6.4 HTTP `quoted-string` after
 * sanitizing control and non-ASCII characters to printable US-ASCII (`%x20-7E`).
 */
const escapeQuotedString = (value: string): string =>
  sanitizeAsciiHeaderValue(value)
    .replaceAll('\\', String.raw`\\`)
    .replaceAll('"', String.raw`\"`);

/**
 * Replaces characters outside printable US-ASCII (`%x20-7E`) so header serialization never emits
 * control characters or non-ASCII bytes. Control characters become spaces and non-ASCII characters
 * become `?`.
 */
const sanitizeAsciiHeaderValue = (value: string): string => {
  let sanitized = '';
  for (const char of value) {
    const codePoint = char.codePointAt(0);
    if (codePoint === undefined) {
      continue;
    }

    if (codePoint >= ASCII_PRINTABLE_MIN && codePoint <= ASCII_PRINTABLE_MAX) {
      sanitized += char;
    } else if (codePoint < ASCII_PRINTABLE_MIN || codePoint === ASCII_DEL) {
      sanitized += ' ';
    } else {
      sanitized += '?';
    }
  }

  return sanitized;
};
