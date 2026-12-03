import type { JSONWebKeySet, JWTPayload } from 'jose';

import { Effect } from 'effect';

import type { McpAuthLogger } from './logger.ts';
import type {
  JwtVerificationProfile,
  McpTokenVerificationError,
  McpTokenVerifier,
} from './token-verifier.ts';

import { invalidTokenError, makeProfiledJwtTokenVerifier } from './token-verifier.ts';

/**
 * Expected JWT `typ` header value emitted by Okta Custom Authorization Servers.
 */
const OKTA_ACCESS_TOKEN_TYP = 'JWT';

/**
 * Accepted normalized `typ` header values for Okta Custom Authorization Server access tokens.
 */
const ACCEPTED_OKTA_ACCESS_TOKEN_TYPS = new Set(['jwt', 'application/jwt']);

/**
 * Default JWKS path appended to an Okta Custom Authorization Server issuer URL.
 */
const OKTA_DEFAULT_JWKS_PATH = '/v1/keys';

/**
 * Trailing-slash pattern stripped from Okta issuer URLs so `iss` matching and `/v1/keys` derivation
 * stay consistent whether or not the caller passes a trailing slash.
 */
const TRAILING_SLASHES_PATTERN = /\/+$/;

/**
 * Configuration for `makeOktaTokenVerifier`.
 */
export type OktaTokenVerifierOptions = {
  /**
   * Okta Custom Authorization Server issuer URL (`iss`), for example
   * `https://dev-123456.okta.com/oauth2/aus1234567890abcdef`. Trailing slashes are stripped to
   * match Okta's `iss` claim and default `/v1/keys` JWKS URL.
   */
  readonly issuer: string;

  /**
   * Exact expected resource server audience (`aud`), matching this MCP server's canonical URI.
   */
  readonly audience: string;

  /**
   * Optional remote JWKS URL. Defaults to `${issuer.replace(/\/+$/, '')}/v1/keys` when `localJwks`
   * is omitted.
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
 * Builds an Okta Custom Authorization Server JWT access-token verifier backed by `jose` remote or
 * local JWKS. Verifies the JWS signature, `typ === 'JWT'`, normalized `iss` (trailing slashes
 * stripped), exact scalar `aud` (canonicalized via `canonicalizeResourceUri`), `exp`, required
 * `sub` and `cid` claims (mapped to `McpPrincipalData.clientId`), required string-array `scp`
 * claim, optional `jti`, and the optional `introspect` active check. Requiring exact resource
 * `aud`, `cid`, and `scp` also rejects Okta ID tokens. Throws a `TypeError` when `audience`,
 * `jwksUri`, or `issuer` (when `localJwks` is omitted) is not a valid absolute URL, or a
 * `RangeError` when `clockToleranceSeconds` is negative or non-finite.
 */
export const makeOktaTokenVerifier = (options: OktaTokenVerifierOptions): McpTokenVerifier =>
  makeProfiledJwtTokenVerifier(
    {
      ...options,
      issuer: options.issuer.replace(TRAILING_SLASHES_PATTERN, ''),
    },
    OKTA_TOKEN_PROFILE,
  );

/**
 * Validates Okta's required `scp` claim as an array of non-empty strings, returning a fresh copy so
 * caller mutations cannot affect `McpPrincipalData.claims`.
 */
const parseOktaScopeClaim = (
  payload: JWTPayload,
): Effect.Effect<ReadonlyArray<string>, McpTokenVerificationError> => {
  const rawScopes = payload['scp'];
  if (!Array.isArray(rawScopes)) {
    return invalidTokenError('Okta access token "scp" claim must be an array of strings.');
  }

  const scopes: Array<string> = [];
  for (const scope of rawScopes) {
    if (typeof scope !== 'string' || scope.trim().length === 0) {
      return invalidTokenError(
        'Okta access token "scp" claim must contain only non-empty strings.',
      );
    }

    scopes.push(scope);
  }

  return Effect.succeed(scopes);
};

/**
 * Okta Custom Authorization Server JWT access-token verification profile used by
 * `makeOktaTokenVerifier`.
 */
const OKTA_TOKEN_PROFILE: JwtVerificationProfile = {
  /**
   * Default Okta Custom Authorization Server JWKS path appended to the normalized issuer.
   */
  defaultJwksPath: OKTA_DEFAULT_JWKS_PATH,

  /**
   * Okta Custom Authorization Server `typ` header value enforced by `jose`.
   */
  expectedTyp: OKTA_ACCESS_TOKEN_TYP,

  /**
   * Normalized Okta `typ` values accepted after verification.
   */
  acceptedTyps: ACCEPTED_OKTA_ACCESS_TOKEN_TYPS,

  /**
   * Error message emitted when `typ` is missing or not `JWT`.
   */
  invalidTypMessage: 'Okta access token must have typ header "JWT".',

  /**
   * Okta Custom Authorization Server client identifier claim name.
   */
  clientIdClaim: 'cid',

  /**
   * Parses Okta's required string-array `scp` claim.
   */
  parseScopes: parseOktaScopeClaim,
};
