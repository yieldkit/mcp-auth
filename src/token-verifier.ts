import type { JSONWebKeySet, JWTPayload, JWTVerifyOptions } from 'jose';

import { Data, Effect, Predicate } from 'effect';
import { createLocalJWKSet, createRemoteJWKSet, jwtVerify } from 'jose';

import type { McpAuthLogger } from './logger.ts';
import type { McpPrincipalData } from './mcp-principal.ts';

import { emitAuthLog, stripUriQueryAndFragment } from './logger.ts';
import { canonicalizeResourceUri } from './protected-resource.ts';

/**
 * Expected RFC 9068 §2.1 JWT `typ` header value for OAuth 2.1 access tokens.
 */
const ACCESS_TOKEN_TYP = 'at+jwt';

/**
 * Accepted normalized RFC 9068 `typ` header values (both short and `application/` media forms).
 */
const ACCEPTED_ACCESS_TOKEN_TYPS = new Set(['at+jwt', 'application/at+jwt']);

/**
 * Default JWKS path appended to `issuer` when neither `jwksUri` nor `localJwks` is given.
 */
const DEFAULT_JWKS_PATH = '/jwks';

/**
 * Trailing-slash pattern stripped from `issuer` before appending a default JWKS path.
 */
const TRAILING_SLASHES_PATTERN = /\/+$/;

/**
 * Whitespace delimiter used to split OAuth 2.1 `scope` claim strings per RFC 6749 §3.3.
 */
const SCOPE_WHITESPACE_PATTERN = /\s+/;

/**
 * Internal profile customizing how `makeProfiledJwtTokenVerifier` resolves default JWKS paths,
 * verifies the JWT `typ` header, and extracts client ID and scope claims.
 */
export type JwtVerificationProfile = {
  /**
   * Default JWKS path appended to `issuer` (with trailing slashes stripped) when neither `jwksUri`
   * nor `localJwks` is given.
   */
  readonly defaultJwksPath: string;

  /**
   * Expected `typ` value passed to `jose`'s `jwtVerify`.
   */
  readonly expectedTyp: string;

  /**
   * Lowercased protected `typ` header values accepted after verification.
   */
  readonly acceptedTyps: ReadonlySet<string>;

  /**
   * Error reason emitted when the protected `typ` header is missing or not in `acceptedTyps`.
   */
  readonly invalidTypMessage: string;

  /**
   * JWT payload claim key holding the OAuth client identifier (for example `'client_id'` or
   * `'cid'`).
   */
  readonly clientIdClaim: string;

  /**
   * Extracts granted OAuth scopes from a verified JWT payload, failing with
   * `McpTokenVerificationError` when the scope claim is invalid.
   */
  readonly parseScopes: (
    payload: JWTPayload,
  ) => Effect.Effect<ReadonlyArray<string>, McpTokenVerificationError>;
};

/**
 * Bounded, client-safe verification error descriptions keyed by `jose` error code so internal
 * transport or fetch diagnostics never leak into public `401` responses.
 */
const JOSE_PUBLIC_REASONS: ReadonlyMap<string, string> = new Map([
  ['ERR_JWT_EXPIRED', 'Access token has expired.'],
  ['ERR_JWT_CLAIM_VALIDATION_FAILED', 'Access token claim validation failed.'],
  ['ERR_JWS_SIGNATURE_VERIFICATION_FAILED', 'Access token signature verification failed.'],
  ['ERR_JWS_INVALID', 'Access token is malformed.'],
  ['ERR_JWT_INVALID', 'Access token is malformed.'],
  ['ERR_JWKS_NO_MATCHING_KEY', 'No matching signing key found for access token.'],
  ['ERR_JWKS_MULTIPLE_MATCHING_KEYS', 'Multiple matching signing keys found for access token.'],
]);

/**
 * `jose` error codes emitted by a remote JWKS resolver that indicate a credential/keyset mismatch
 * rather than an upstream key-service outage.
 */
const JWKS_CREDENTIAL_ERROR_CODES = new Set([
  'ERR_JWKS_NO_MATCHING_KEY',
  'ERR_JWKS_MULTIPLE_MATCHING_KEYS',
  'ERR_JWK_INVALID',
  'ERR_JWKS_INVALID',
]);

/**
 * Private sentinel thrown by the wrapped remote JWKS resolver when fetching signing keys fails due
 * to an upstream outage, timeout, or transport error.
 */
class JwksUnavailableError extends Data.TaggedError('JwksUnavailableError')<{
  /**
   * Public message describing the temporary signing-key outage.
   */
  readonly reason: string;
}> {}

/**
 * Machine-readable failure codes emitted by `McpTokenVerificationError`.
 */
export type McpTokenErrorCode =
  | 'missing_token'
  | 'invalid_token'
  | 'insufficient_scope'
  | 'temporarily_unavailable';

/**
 * Tagged failure raised when an MCP Bearer access token is missing, invalid, revoked, or lacks
 * required scopes.
 */
export class McpTokenVerificationError extends Data.TaggedError('McpTokenVerificationError')<{
  /**
   * Human-readable explanation of why token verification failed.
   */
  readonly reason: string;

  /**
   * Machine-readable OAuth 2.1 error classification.
   */
  readonly code: McpTokenErrorCode;

  /**
   * Optional list of required scopes when `code` is `'insufficient_scope'`.
   */
  readonly requiredScopes?: ReadonlyArray<string> | undefined;
}> {}

/**
 * Function verifying a raw Bearer token string into an authenticated `McpPrincipalData`.
 */
export type McpTokenVerifier = (
  token: string,
) => Effect.Effect<McpPrincipalData, McpTokenVerificationError>;

/**
 * Configuration for `makeJwtTokenVerifier`.
 */
export type JwtTokenVerifierOptions = {
  /**
   * Expected OAuth 2.1 Authorization Server issuer (`iss`).
   */
  readonly issuer: string;

  /**
   * Exact expected resource server audience (`aud`), matching this MCP server's canonical URI.
   */
  readonly audience: string;

  /**
   * Optional remote JWKS URL. Defaults to `${issuer.replace(/\/+$/, '')}/jwks` when `localJwks` is
   * omitted so path-prefixed issuers keep their path segment.
   */
  readonly jwksUri?: string | undefined;

  /**
   * Optional in-memory JWKS used for offline verification and unit tests instead of fetching remote
   * keys over HTTP.
   */
  readonly localJwks?: JSONWebKeySet | undefined;

  /**
   * Optional clock skew tolerance in seconds applied to `exp` and `nbf` validation.
   */
  readonly clockToleranceSeconds?: number | undefined;

  /**
   * Optional revocation or active-status hook called after signature and claim verification.
   * Returning `false` rejects the token with `code: 'invalid_token'`.
   */
  readonly introspect?: ((token: string) => Effect.Effect<boolean>) | undefined;

  /**
   * Optional logger instance used for token verification and introspection events. Falls back to
   * `McpAuthLoggerService` in the fiber context and then Effect's ambient logger.
   */
  readonly logger?: McpAuthLogger | undefined;
};

/**
 * Builds an RFC 9068 `at+jwt` verifier backed by `jose` remote or local JWKS. Verifies the JWS
 * signature, `typ === 'at+jwt'`, `iss`, exact scalar `aud` (canonicalized via
 * `canonicalizeResourceUri`), `exp`, required `sub` and `client_id` claims, optional `scope` and
 * `jti`, and the optional `introspect` active check. Throws a `TypeError` when `audience`,
 * `jwksUri`, or `issuer` (when `localJwks` is omitted) is not a valid absolute URL, or a
 * `RangeError` when `clockToleranceSeconds` is negative or non-finite.
 */
export const makeJwtTokenVerifier = (options: JwtTokenVerifierOptions): McpTokenVerifier =>
  makeProfiledJwtTokenVerifier(options, RFC9068_TOKEN_PROFILE);

/**
 * Internal factory shared by JWT access-token verifiers (`makeJwtTokenVerifier` and
 * `makeOktaTokenVerifier`). Verifies JWS signatures against local or remote JWKS, enforces
 * profile-specific `typ`, client ID, and scope claims, checks exact `iss` and single-resource
 * `aud`, and runs the optional `introspect` active check. Throws a `TypeError` when `audience`,
 * `jwksUri`, or `issuer` (when `localJwks` is omitted) is not a valid absolute URL, or a
 * `RangeError` when `clockToleranceSeconds` is negative or non-finite.
 */
export const makeProfiledJwtTokenVerifier = (
  options: JwtTokenVerifierOptions,
  profile: JwtVerificationProfile,
): McpTokenVerifier => {
  validateClockTolerance(options.clockToleranceSeconds);
  const expectedAudience = canonicalizeResourceUri(options.audience);
  const logResource = stripUriQueryAndFragment(expectedAudience);
  const keySet = resolveKeySet(options, profile.defaultJwksPath);
  const verifyOptions: JWTVerifyOptions = {
    issuer: options.issuer,
    audience: expectedAudience,
    typ: profile.expectedTyp,
  };
  if (options.clockToleranceSeconds !== undefined) {
    verifyOptions.clockTolerance = options.clockToleranceSeconds;
  }

  return (token) =>
    Effect.gen(function* () {
      if (token.trim().length === 0) {
        return yield* invalidTokenError('Access token is empty.');
      }

      const verified = yield* Effect.tryPromise({
        try: () => jwtVerify(token, keySet, verifyOptions),
        catch: mapJwtVerifyError,
      });
      const typ = verified.protectedHeader.typ?.toLowerCase();
      if (typ === undefined || !profile.acceptedTyps.has(typ)) {
        return yield* invalidTokenError(profile.invalidTypMessage);
      }

      const principal = yield* extractPrincipal(verified.payload, profile, {
        expectedIssuer: options.issuer,
        expectedAudience,
        rawToken: token,
      });
      const introspect = options.introspect;
      if (introspect !== undefined) {
        const active = yield* Effect.suspend(() => introspect(token)).pipe(
          Effect.catchDefect(() =>
            Effect.fail(
              makeUnavailableError('Token introspection service is temporarily unavailable.'),
            ),
          ),
        );
        if (!active) {
          yield* emitAuthLog(options.logger, 'warn', 'mcp.auth.introspection_inactive', {
            resource: logResource,
            subject: principal.subject,
            clientId: principal.clientId,
            jti: principal.jti ?? undefined,
          });
          return yield* invalidTokenError('Access token is inactive or has been revoked.');
        }
      }

      return principal;
    });
};

/**
 * Fails an Effect with an `invalid_token` verification error carrying `reason`.
 */
export const invalidTokenError = (
  reason: string,
): Effect.Effect<never, McpTokenVerificationError> => Effect.fail(makeInvalidTokenError(reason));

/**
 * Validates that an optional `clockToleranceSeconds` option is a non-negative finite number.
 */
const validateClockTolerance = (clockToleranceSeconds: number | undefined): void => {
  if (
    clockToleranceSeconds !== undefined &&
    (!Number.isFinite(clockToleranceSeconds) || clockToleranceSeconds < 0)
  ) {
    throw new RangeError('clockToleranceSeconds must be a non-negative finite number.');
  }
};

/**
 * Selects a local JWKS resolver when `localJwks` is provided or creates a remote JWKS resolver
 * pointing to `jwksUri` or `${issuer.replace(/\/+$/, '')}${defaultJwksPath}`. Wraps remote key
 * fetches so upstream HTTP/network/timeout outages surface as `JwksUnavailableError` rather than
 * credential failures.
 */
const resolveKeySet = (options: JwtTokenVerifierOptions, defaultJwksPath: string) => {
  if (options.localJwks !== undefined) {
    return createLocalJWKSet(options.localJwks);
  }

  const jwksUrl =
    options.jwksUri !== undefined
      ? new URL(options.jwksUri)
      : new URL(`${options.issuer.replace(TRAILING_SLASHES_PATTERN, '')}${defaultJwksPath}`);
  const remoteKeySet = createRemoteJWKSet(jwksUrl);
  return async (
    protectedHeader?: Parameters<typeof remoteKeySet>[0],
    token?: Parameters<typeof remoteKeySet>[1],
  ) => {
    try {
      return await remoteKeySet(protectedHeader, token);
    } catch (cause) {
      const code = readJoseErrorCode(cause);
      if (code !== undefined && JWKS_CREDENTIAL_ERROR_CODES.has(code)) {
        throw cause;
      }

      throw new JwksUnavailableError({
        reason: 'Signing key service is temporarily unavailable.',
      });
    }
  };
};

/**
 * Validates required access-token claims against `profile` on a verified JWT payload and constructs
 * `McpPrincipalData`.
 */
const extractPrincipal = (
  payload: JWTPayload,
  profile: JwtVerificationProfile,
  context: {
    readonly expectedIssuer: string;
    readonly expectedAudience: string;
    readonly rawToken: string;
  },
): Effect.Effect<McpPrincipalData, McpTokenVerificationError> =>
  Effect.gen(function* () {
    const core = yield* validateCoreClaims(
      payload,
      profile.clientIdClaim,
      context.expectedIssuer,
      context.expectedAudience,
    );
    const scopes = yield* profile.parseScopes(payload);
    if (payload.jti !== undefined && typeof payload.jti !== 'string') {
      return yield* invalidTokenError('Access token "jti" claim must be a string when present.');
    }

    return {
      subject: core.subject,
      clientId: core.clientId,
      audience: context.expectedAudience,
      scopes,
      jti: payload.jti ?? null,
      issuer: core.issuer,
      expiresAt: core.expiresAt,
      rawToken: context.rawToken,
      claims: { ...payload },
    };
  });

/**
 * Validates required identity, client ID, issuer, audience, and expiration claims.
 */
const validateCoreClaims = (
  payload: JWTPayload,
  clientIdClaim: string,
  expectedIssuer: string,
  expectedAudience: string,
): Effect.Effect<
  {
    readonly subject: string;
    readonly clientId: string;
    readonly issuer: string;
    readonly expiresAt: number;
  },
  McpTokenVerificationError
> => {
  if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
    return invalidTokenError('Access token is missing a valid "sub" claim.');
  }

  const clientId = payload[clientIdClaim];
  if (typeof clientId !== 'string' || clientId.length === 0) {
    return invalidTokenError(`Access token is missing a valid "${clientIdClaim}" claim.`);
  }

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    return invalidTokenError('Access token is missing a valid "exp" claim.');
  }

  if (payload.iss !== expectedIssuer) {
    return invalidTokenError(
      'Access token issuer does not match the expected authorization server.',
    );
  }

  if (!matchesAudience(payload.aud, expectedAudience)) {
    return invalidTokenError('Access token audience does not match this MCP resource.');
  }

  return Effect.succeed({
    subject: payload.sub,
    clientId,
    issuer: payload.iss,
    expiresAt: payload.exp,
  });
};

/**
 * Checks whether a JWT `aud` claim is a single scalar string matching `expected`. Array `aud`
 * claims (singleton or multi-element) are rejected to enforce single-resource token binding.
 */
const matchesAudience = (
  aud: string | ReadonlyArray<string> | undefined,
  expected: string,
): boolean => typeof aud === 'string' && aud === expected;

/**
 * Parses an optional space-delimited RFC 9068 `scope` claim into an array of non-empty scope
 * strings, failing when `scope` is present with a non-string type.
 */
const parseRfc9068ScopeClaim = (
  payload: JWTPayload,
): Effect.Effect<ReadonlyArray<string>, McpTokenVerificationError> => {
  const scopeClaim = payload['scope'];
  if (scopeClaim === undefined) {
    return Effect.succeed([]);
  }

  if (typeof scopeClaim !== 'string') {
    return invalidTokenError('Access token "scope" claim must be a string when present.');
  }

  return Effect.succeed(
    scopeClaim
      .trim()
      .split(SCOPE_WHITESPACE_PATTERN)
      .filter((scope) => scope.length > 0),
  );
};

/**
 * Builds an `McpTokenVerificationError` with `code: 'invalid_token'`.
 */
const makeInvalidTokenError = (reason: string): McpTokenVerificationError =>
  new McpTokenVerificationError({
    code: 'invalid_token',
    reason,
  });

/**
 * Builds an `McpTokenVerificationError` with `code: 'temporarily_unavailable'`.
 */
const makeUnavailableError = (reason: string): McpTokenVerificationError =>
  new McpTokenVerificationError({
    code: 'temporarily_unavailable',
    reason,
  });

/**
 * Extracts a `jose` string error `code` when present on an error object.
 */
const readJoseErrorCode = (cause: unknown): string | undefined => {
  if (cause instanceof Error && 'code' in cause && typeof cause.code === 'string') {
    return cause.code;
  }

  return undefined;
};

/**
 * Maps an error thrown by `jwtVerify` (or the wrapped remote JWKS resolver) into a typed
 * `McpTokenVerificationError` with a bounded, client-safe reason string.
 */
const mapJwtVerifyError = (cause: unknown): McpTokenVerificationError => {
  if (Predicate.isTagged(cause, 'JwksUnavailableError')) {
    return makeUnavailableError('Signing key service is temporarily unavailable.');
  }

  const code = readJoseErrorCode(cause);
  if (code !== undefined) {
    return makeInvalidTokenError(
      JOSE_PUBLIC_REASONS.get(code) ?? 'Access token verification failed.',
    );
  }

  return makeInvalidTokenError('Access token verification failed.');
};

/**
 * RFC 9068 `at+jwt` verification profile used by `makeJwtTokenVerifier`.
 */
const RFC9068_TOKEN_PROFILE: JwtVerificationProfile = {
  /**
   * Default JWKS path appended to issuers when `jwksUri` is omitted.
   */
  defaultJwksPath: DEFAULT_JWKS_PATH,

  /**
   * RFC 9068 §2.1 `typ` header value enforced by `jose`.
   */
  expectedTyp: ACCESS_TOKEN_TYP,

  /**
   * Normalized RFC 9068 `typ` values accepted after verification.
   */
  acceptedTyps: ACCEPTED_ACCESS_TOKEN_TYPS,

  /**
   * Error message emitted when `typ` is missing or not `at+jwt`.
   */
  invalidTypMessage: 'Access token must have typ header "at+jwt".',

  /**
   * RFC 9068 §2.2 client identifier claim name.
   */
  clientIdClaim: 'client_id',

  /**
   * Parses the optional space-delimited RFC 9068 `scope` claim.
   */
  parseScopes: parseRfc9068ScopeClaim,
};
