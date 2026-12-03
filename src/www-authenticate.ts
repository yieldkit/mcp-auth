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
  | 'insufficient_user_authentication'
  | 'invalid_dpop_proof'
  | 'use_dpop_nonce';

/**
 * HTTP authentication scheme of a challenge: RFC 6750 `Bearer` or RFC 9449 `DPoP`.
 */
export type ChallengeScheme = 'Bearer' | 'DPoP';

/**
 * Which challenges a response carries when DPoP is enabled. Omit it on a response to send a single
 * `Bearer` challenge.
 */
export type DPoPChallengeOptions = {
  /**
   * Schemes to challenge with, each as its own challenge in `WWW-Authenticate`.
   */
  readonly schemes: ReadonlyArray<ChallengeScheme>;

  /**
   * Proof algorithms advertised as `algs` on the `DPoP` challenge.
   */
  readonly algorithms: ReadonlyArray<string>;

  /**
   * Nonce sent in the `DPoP-Nonce` response header, when the server issues nonces.
   */
  readonly nonce?: string | undefined;
};

/**
 * Parameters used to format an RFC 9728 §5.1 / RFC 6750 / MCP `WWW-Authenticate` header.
 */
export type BearerChallengeOptions = {
  /**
   * Authentication scheme of the challenge. Defaults to `Bearer`.
   */
  readonly scheme?: ChallengeScheme | undefined;

  /**
   * RFC 9449 `algs` parameter: proof algorithms the server accepts. Only sent on `DPoP`.
   */
  readonly algs?: ReadonlyArray<string> | undefined;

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
   * DPoP challenges to send instead of a single `Bearer` challenge.
   */
  readonly dpop?: DPoPChallengeOptions | undefined;

  /**
   * Canonical RFC 9728 Protected Resource Metadata URL advertised in `WWW-Authenticate`.
   */
  readonly resourceMetadataUrl: string;

  /**
   * Optional error code: RFC 6750 `invalid_token`, or RFC 9449 `invalid_dpop_proof` or
   * `use_dpop_nonce`. Omit when no access token was presented.
   */
  readonly error?: 'invalid_token' | 'invalid_dpop_proof' | 'use_dpop_nonce' | undefined;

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
   * DPoP challenges to send instead of a single `Bearer` challenge.
   */
  readonly dpop?: DPoPChallengeOptions | undefined;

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
   * DPoP challenges to send instead of a single `Bearer` challenge.
   */
  readonly dpop?: DPoPChallengeOptions | undefined;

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
  const scheme = options.scheme ?? 'Bearer';
  if (options.error !== undefined) {
    params.push(`error="${escapeQuotedString(options.error)}"`);
  }

  if (options.errorDescription !== undefined) {
    params.push(`error_description="${escapeQuotedString(options.errorDescription)}"`);
  }

  pushListParam(params, 'scope', options.scope);
  pushListParam(params, 'acr_values', options.acrValues);

  if (options.maxAge !== undefined) {
    params.push(`max_age="${String(validateMaxAge(options.maxAge))}"`);
  }

  if (scheme === 'DPoP') {
    pushListParam(params, 'algs', options.algs);
  }

  params.push(`resource_metadata="${escapeQuotedString(options.resourceMetadataUrl)}"`);
  return `${scheme} ${params.join(', ')}`;
};

/**
 * Builds a `401 Unauthorized` JSON response with `WWW-Authenticate` and `Cache-Control: no-store`.
 */
export const unauthorizedResponse = (
  options: UnauthorizedResponseOptions,
): HttpServerResponse.HttpServerResponse => {
  const headers = challengeHeaders(
    {
      resourceMetadataUrl: options.resourceMetadataUrl,
      error: options.error,
      errorDescription: options.errorDescription,
      scope: options.scope,
    },
    options.dpop,
  );
  const body = {
    error: options.error ?? 'unauthorized',
    error_description: options.errorDescription ?? DEFAULT_UNAUTHORIZED_DESCRIPTION,
  };
  return HttpServerResponse.jsonUnsafe(body, { status: HTTP_UNAUTHORIZED }).pipe(
    HttpServerResponse.setHeaders(headers),
  );
};

/**
 * Builds a `403 Forbidden` JSON response with a Bearer `insufficient_scope` challenge and
 * `Cache-Control: no-store`.
 */
export const insufficientScopeResponse = (
  options: InsufficientScopeResponseOptions,
): HttpServerResponse.HttpServerResponse => {
  const headers = challengeHeaders(
    {
      resourceMetadataUrl: options.resourceMetadataUrl,
      error: 'insufficient_scope',
      errorDescription: options.errorDescription,
      scope: options.scope,
    },
    options.dpop,
  );
  const body = {
    error: 'insufficient_scope',
    error_description: options.errorDescription ?? DEFAULT_INSUFFICIENT_SCOPE_DESCRIPTION,
    scope: options.scope.join(' '),
  };
  return HttpServerResponse.jsonUnsafe(body, { status: HTTP_FORBIDDEN }).pipe(
    HttpServerResponse.setHeaders(headers),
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
  const headers = challengeHeaders(
    {
      resourceMetadataUrl: options.resourceMetadataUrl,
      error: 'insufficient_user_authentication',
      errorDescription,
      scope: options.scope,
      acrValues: options.acrValues,
      maxAge: options.maxAge,
    },
    options.dpop,
  );
  const acrValues = options.acrValues?.filter((acr) => acr.length > 0) ?? [];
  const body = {
    error: 'insufficient_user_authentication',
    error_description: errorDescription,
    acr_values: acrValues.length > 0 ? acrValues.join(' ') : undefined,
    max_age: options.maxAge,
  };
  return HttpServerResponse.jsonUnsafe(body, { status: HTTP_UNAUTHORIZED }).pipe(
    HttpServerResponse.setHeaders(headers),
  );
};

/**
 * Builds the `WWW-Authenticate`, `Cache-Control` and optional `DPoP-Nonce` headers of an error
 * response: one challenge per scheme in `dpop.schemes`, or a single `Bearer` challenge.
 */
const challengeHeaders = (
  params: BearerChallengeOptions,
  dpop: DPoPChallengeOptions | undefined,
): ChallengeHeaders => {
  const schemes =
    dpop === undefined || dpop.schemes.length === 0 ? ['Bearer' as const] : dpop.schemes;
  const challenge = schemes
    .map((scheme) => formatBearerChallenge({ ...params, scheme, algs: dpop?.algorithms }))
    .join(', ');
  const headers = { 'www-authenticate': challenge, 'cache-control': NO_STORE_CACHE_CONTROL };
  return dpop?.nonce === undefined ? headers : { ...headers, 'dpop-nonce': dpop.nonce };
};

/**
 * Headers of an authentication error response.
 */
type ChallengeHeaders = {
  /**
   * One or more challenges.
   */
  readonly 'www-authenticate': string;

  /**
   * Always `no-store`.
   */
  readonly 'cache-control': string;

  /**
   * RFC 9449 nonce the client must put in its next proof.
   */
  readonly 'dpop-nonce'?: string;
};

/**
 * Appends `name="a b c"` to `params` when `values` holds a non-empty string.
 */
const pushListParam = (
  params: Array<string>,
  name: string,
  values: ReadonlyArray<string> | undefined,
): void => {
  const normalized = values?.filter((value) => value.length > 0) ?? [];
  if (normalized.length > 0) {
    params.push(`${name}="${escapeQuotedString(normalized.join(' '))}"`);
  }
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
