import type { JWTPayload } from 'jose';

import { Clock, Data, DateTime, Effect, Option, Schema } from 'effect';
import { base64url, calculateJwkThumbprint, EmbeddedJWK, jwtVerify } from 'jose';

import type { McpPrincipalData } from './mcp-principal.ts';

/**
 * Asymmetric JWS algorithms a DPoP proof may be signed with. RFC 9449 §4.3 forbids `none` and
 * symmetric (MAC) algorithms because the proof must show possession of a private key.
 */
export const DPOP_ALGORITHMS = [
  'ES256',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
  'RS256',
  'RS384',
  'RS512',
  'EdDSA',
  'Ed25519',
] as const;

/**
 * An asymmetric JWS algorithm accepted for DPoP proofs.
 */
export type DPoPAlgorithm = (typeof DPOP_ALGORITHMS)[number];

/**
 * Algorithms accepted when `DPoPConfig.algorithms` is omitted.
 */
const DEFAULT_DPOP_ALGORITHMS: ReadonlyArray<DPoPAlgorithm> = ['ES256', 'PS256', 'RS256', 'EdDSA'];

/**
 * Default maximum age in seconds of a proof, measured from its `iat` claim.
 */
const DEFAULT_PROOF_MAX_AGE_SECONDS = 60;

/**
 * Default number of seconds a proof's `iat` may lie in the future.
 */
const DEFAULT_CLOCK_SKEW_SECONDS = 5;

/**
 * Default capacity of `makeMemoryDPoPReplayCache`.
 */
const DEFAULT_REPLAY_CACHE_ENTRIES = 100_000;

/**
 * Longest `jti` accepted, which bounds the memory a replay cache entry can take.
 */
const MAX_JTI_LENGTH = 256;

/**
 * Milliseconds per second.
 */
const MS_PER_SECOND = 1000;

/**
 * JWK members that only private or symmetric keys carry. A proof's `jwk` must have none of them.
 */
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'] as const;

/**
 * A percent-encoded octet.
 */
const PERCENT_ESCAPE_PATTERN = /%[0-9A-Fa-f]{2}/gu;

/**
 * An RFC 3986 §2.3 unreserved character.
 */
const UNRESERVED_CHAR_PATTERN = /^[A-Za-z0-9\-._~]$/u;

/**
 * Remembers DPoP proof identifiers so a proof can't be used twice (RFC 9449 §11.1).
 */
export type DPoPReplayCache = {
  /**
   * Records `key` until `expiresAtSeconds`, an integer Unix time at which the entry may be dropped
   * (exclusive: from that second on the proof is outside its accepted window). Succeeds with `true`
   * when the key was new, and `false` when it was already recorded and not yet expired. Fail or die
   * when the cache can't answer; the request is then rejected with `503`.
   */
  readonly remember: (key: string, expiresAtSeconds: number) => Effect.Effect<boolean>;
};

/**
 * Issues and checks server-provided DPoP nonces (RFC 9449 §8).
 */
export type DPoPNonceProvider = {
  /**
   * Returns the nonce clients should put in their next proof. Sent in the `DPoP-Nonce` header.
   */
  readonly current: Effect.Effect<string>;

  /**
   * Returns whether `nonce` from a proof is still accepted.
   */
  readonly isValid: (nonce: string) => Effect.Effect<boolean>;
};

/**
 * DPoP (RFC 9449) settings of `McpAuthConfig.dpop`. Setting it accepts DPoP-bound access tokens,
 * and rejects a DPoP-bound token sent with the `Bearer` scheme.
 */
export type DPoPConfig = {
  /**
   * Whether every request must use a DPoP-bound access token. When `false` (the default), Bearer
   * tokens are still accepted, except for tools annotated `McpAuth.DPoP`.
   */
  readonly required?: boolean | undefined;

  /**
   * Algorithms accepted for proofs. Defaults to `ES256`, `PS256`, `RS256` and `EdDSA`.
   */
  readonly algorithms?: ReadonlyArray<DPoPAlgorithm> | undefined;

  /**
   * Maximum age of a proof in seconds, measured from its `iat` claim. Defaults to 60.
   */
  readonly proofMaxAgeSeconds?: number | undefined;

  /**
   * Seconds a proof's `iat` may lie in the future. Defaults to 5.
   */
  readonly clockSkewSeconds?: number | undefined;

  /**
   * Store of used proof identifiers. Defaults to a per-process `makeMemoryDPoPReplayCache()`. Use a
   * shared store when several server instances handle the same clients.
   */
  readonly replayCache?: DPoPReplayCache | undefined;

  /**
   * Optional server nonces. When set, every proof must carry a nonce `isValid` accepts.
   */
  readonly nonce?: DPoPNonceProvider | undefined;
};

/**
 * Validated DPoP settings.
 */
export type ResolvedDPoPConfig = {
  /**
   * Whether every request must use DPoP.
   */
  readonly required: boolean;

  /**
   * Algorithms accepted for proofs.
   */
  readonly algorithms: ReadonlyArray<DPoPAlgorithm>;

  /**
   * Maximum proof age in seconds.
   */
  readonly proofMaxAgeSeconds: number;

  /**
   * Seconds a proof's `iat` may lie in the future.
   */
  readonly clockSkewSeconds: number;

  /**
   * Store of used proof identifiers.
   */
  readonly replayCache: DPoPReplayCache;

  /**
   * Optional nonce provider.
   */
  readonly nonce: DPoPNonceProvider | undefined;
};

/**
 * Why a DPoP proof was rejected: `invalid_dpop_proof`, `use_dpop_nonce` (the client must retry with
 * the nonce in the `DPoP-Nonce` header), or `temporarily_unavailable` when the replay cache or
 * nonce provider failed.
 */
export class DPoPProofError extends Data.TaggedError('DPoPProofError')<{
  /**
   * Error code sent in the `DPoP` challenge, or `temporarily_unavailable` for a `503`.
   */
  readonly code: 'invalid_dpop_proof' | 'use_dpop_nonce' | 'temporarily_unavailable';

  /**
   * Human-readable reason, safe to send to the client.
   */
  readonly reason: string;
}> {}

/**
 * Request facts a proof is checked against.
 */
export type DPoPProofInput = {
  /**
   * Value of the `DPoP` request header.
   */
  readonly proof: string;

  /**
   * Access token from the `Authorization: DPoP` header.
   */
  readonly accessToken: string;

  /**
   * `jkt` member of the access token's `cnf` claim.
   */
  readonly expectedThumbprint: string;

  /**
   * HTTP method of the request.
   */
  readonly method: string;

  /**
   * Public URI of the request without query and fragment.
   */
  readonly uri: string;
};

/**
 * Schema of the claims RFC 9449 §4.2 requires in a proof, plus the optional `nonce`.
 */
const DPoPProofClaims = Schema.Struct({
  /**
   * Unique proof identifier.
   */
  jti: Schema.String,

  /**
   * HTTP method of the request.
   */
  htm: Schema.String,

  /**
   * HTTP URI of the request, without query and fragment.
   */
  htu: Schema.String,

  /**
   * Creation time in Unix seconds.
   */
  iat: Schema.Finite,

  /**
   * Base64url SHA-256 hash of the access token.
   */
  ath: Schema.String,

  /**
   * Server-provided nonce, when the server requires one.
   */
  nonce: Schema.optional(Schema.String),
});

/**
 * Cached decoder for proof claims.
 */
const decodeProofClaims = Schema.decodeUnknownOption(DPoPProofClaims);

/**
 * Cached decoder for an access token's `cnf` claim.
 */
const decodeConfirmation = Schema.decodeUnknownOption(
  Schema.Struct({
    /**
     * Base64url SHA-256 JWK thumbprint of the key the token is bound to.
     */
    jkt: Schema.String,
  }),
);

/**
 * Validates `config` and fills in defaults. Throws a `TypeError` for an unsupported algorithm or a
 * negative or non-integer duration.
 */
export const resolveDPoPConfig = (config: DPoPConfig): ResolvedDPoPConfig => {
  const algorithms = config.algorithms ?? DEFAULT_DPOP_ALGORITHMS;
  if (algorithms.length === 0) {
    throw new TypeError('dpop.algorithms must list at least one algorithm.');
  }

  for (const algorithm of algorithms) {
    if (!DPOP_ALGORITHMS.includes(algorithm)) {
      throw new TypeError(
        `dpop.algorithms contains ${JSON.stringify(algorithm)}, which is not an asymmetric JWS algorithm.`,
      );
    }
  }

  // JavaScript callers can pass a string such as 'true' from an environment variable.
  const required: unknown = config.required;
  if (required !== undefined && typeof required !== 'boolean') {
    throw new TypeError('dpop.required must be a boolean.');
  }

  return {
    required: required === true,
    algorithms: [...algorithms],
    proofMaxAgeSeconds: validateSeconds(
      config.proofMaxAgeSeconds ?? DEFAULT_PROOF_MAX_AGE_SECONDS,
      'dpop.proofMaxAgeSeconds',
    ),
    clockSkewSeconds: validateSeconds(
      config.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS,
      'dpop.clockSkewSeconds',
    ),
    replayCache: config.replayCache ?? makeMemoryDPoPReplayCache(),
    nonce: config.nonce,
  };
};

/**
 * Returns the `jkt` of an access token's `cnf` claim, or `undefined` when the token is not bound to
 * a DPoP key.
 */
export const confirmationThumbprint = (claims: McpPrincipalData['claims']): string | undefined => {
  if (!Object.hasOwn(claims, 'cnf')) {
    return undefined;
  }

  const confirmation = decodeConfirmation(claims['cnf']);
  return Option.isSome(confirmation) && confirmation.value.jkt.length > 0
    ? confirmation.value.jkt
    : undefined;
};

/**
 * Verifies a DPoP proof as RFC 9449 §4.3 requires: a single compact JWS with `typ: dpop+jwt`, an
 * accepted asymmetric `alg`, a public `jwk` that verifies the signature and whose thumbprint is the
 * token's `cnf.jkt`, matching `htm` and `htu`, a recent `iat`, the hash of the access token in
 * `ath`, a valid `nonce` when nonces are on, and a `jti` that was not seen before. Succeeds with
 * the key thumbprint.
 */
export const verifyDPoPProof = (
  input: DPoPProofInput,
  config: ResolvedDPoPConfig,
): Effect.Effect<string, DPoPProofError> =>
  Effect.gen(function* () {
    if (input.proof.includes(',') || input.proof.trim() !== input.proof) {
      return yield* invalidProof('Send exactly one DPoP proof.');
    }

    const nowMillis = yield* Clock.currentTimeMillis;
    const verified = yield* Effect.tryPromise({
      try: () =>
        jwtVerify(input.proof, EmbeddedJWK, {
          typ: 'dpop+jwt',
          algorithms: [...config.algorithms],
          currentDate: DateTime.toDateUtc(DateTime.makeUnsafe(nowMillis)),
        }),
      catch: () =>
        new DPoPProofError({ code: 'invalid_dpop_proof', reason: 'Invalid DPoP proof.' }),
    });
    const jwk = verified.protectedHeader.jwk;
    if (jwk === undefined) {
      return yield* invalidProof('DPoP proof has no jwk header.');
    }

    // jose imports an RSA JWK that has CRT members but no `d` as a public key, so check members.
    if (PRIVATE_JWK_MEMBERS.some((member) => Object.hasOwn(jwk, member))) {
      return yield* invalidProof('DPoP proof jwk must be a public key.');
    }

    const claims = yield* readProofClaims(verified.payload);
    const thumbprint = yield* Effect.tryPromise({
      try: () => calculateJwkThumbprint(jwk, 'sha256'),
      catch: () =>
        new DPoPProofError({ code: 'invalid_dpop_proof', reason: 'Invalid DPoP proof key.' }),
    });
    if (thumbprint !== input.expectedThumbprint) {
      return yield* invalidProof('DPoP proof key does not match the access token.');
    }

    if (claims.htm !== input.method) {
      return yield* invalidProof('DPoP proof htm does not match the request method.');
    }

    const htu = normalizeProofUri(claims.htu);
    if (htu === undefined || htu !== normalizeHttpUri(input.uri)) {
      return yield* invalidProof('DPoP proof htu does not match the request URI.');
    }

    if (claims.ath !== (yield* accessTokenHash(input.accessToken))) {
      return yield* invalidProof('DPoP proof ath does not match the access token.');
    }

    const nowSeconds = Math.floor(nowMillis / MS_PER_SECOND);
    const age = nowSeconds - claims.iat;
    if (age < -config.clockSkewSeconds || age > config.proofMaxAgeSeconds) {
      return yield* invalidProof('DPoP proof iat is outside the accepted window.');
    }

    yield* checkNonce(claims.nonce, config.nonce);
    const fresh = yield* Effect.suspend(() =>
      // Accepted while `now - iat <= proofMaxAgeSeconds`, so the first second it isn't.
      config.replayCache.remember(
        `${thumbprint}:${claims.jti}`,
        Math.floor(claims.iat + config.proofMaxAgeSeconds) + 1,
      ),
    ).pipe(Effect.catchCause(() => Effect.fail(unavailable('DPoP replay cache is unavailable.'))));
    if (!fresh) {
      return yield* invalidProof('DPoP proof has already been used.');
    }

    return thumbprint;
  });

/**
 * Creates an in-memory `DPoPReplayCache` holding up to `maxEntries` unexpired proof identifiers.
 * When it is full of unexpired entries it refuses new ones (the request gets `503`) rather than
 * forgetting an identifier that could then be replayed. It only protects a single process.
 */
export const makeMemoryDPoPReplayCache = (
  options: { readonly maxEntries?: number | undefined } = {},
): DPoPReplayCache => {
  const maxEntries = options.maxEntries ?? DEFAULT_REPLAY_CACHE_ENTRIES;
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new TypeError('maxEntries must be a positive integer.');
  }

  const entries = new Map<string, number>();
  // Earliest expiry of any entry, so a full cache with nothing expired fails without a scan.
  let earliestExpiry = Number.POSITIVE_INFINITY;
  /**
   * Drops expired entries and recomputes `earliestExpiry`.
   */
  const prune = (nowSeconds: number): void => {
    earliestExpiry = Number.POSITIVE_INFINITY;
    for (const [entryKey, entryExpiry] of entries) {
      if (entryExpiry <= nowSeconds) {
        entries.delete(entryKey);
      } else {
        earliestExpiry = Math.min(earliestExpiry, entryExpiry);
      }
    }
  };
  return {
    remember: (key, expiresAtSeconds) =>
      Effect.flatMap(Clock.currentTimeMillis, (nowMillis) => {
        const nowSeconds = Math.floor(nowMillis / MS_PER_SECOND);
        const existing = entries.get(key);
        if (existing !== undefined && existing > nowSeconds) {
          return Effect.succeed(false);
        }

        if (entries.size >= maxEntries && earliestExpiry <= nowSeconds) {
          prune(nowSeconds);
        }

        if (entries.size >= maxEntries && existing === undefined) {
          return Effect.die(new Error('DPoP replay cache is full.'));
        }

        entries.set(key, expiresAtSeconds);
        earliestExpiry = Math.min(earliestExpiry, expiresAtSeconds);
        return Effect.succeed(true);
      }),
  };
};

/**
 * Decodes the required proof claims and bounds the `jti` length.
 */
const readProofClaims = (payload: JWTPayload) => {
  const claims = decodeProofClaims(payload);
  if (Option.isNone(claims)) {
    return invalidProof('DPoP proof is missing jti, htm, htu, iat, or ath.');
  }

  if (claims.value.jti.length === 0 || claims.value.jti.length > MAX_JTI_LENGTH) {
    return invalidProof('DPoP proof jti is empty or too long.');
  }

  return Effect.succeed(claims.value);
};

/**
 * Requires a nonce `provider` accepts when nonces are on.
 */
const checkNonce = (
  nonce: string | undefined,
  provider: DPoPNonceProvider | undefined,
): Effect.Effect<void, DPoPProofError> => {
  if (provider === undefined) {
    return Effect.void;
  }

  if (nonce === undefined) {
    return Effect.fail(
      new DPoPProofError({ code: 'use_dpop_nonce', reason: 'DPoP proof must carry a nonce.' }),
    );
  }

  return Effect.suspend(() => provider.isValid(nonce)).pipe(
    Effect.catchCause(() => Effect.fail(unavailable('DPoP nonce service is unavailable.'))),
    Effect.flatMap((valid) =>
      valid
        ? Effect.void
        : Effect.fail(
            new DPoPProofError({ code: 'use_dpop_nonce', reason: 'DPoP nonce is invalid.' }),
          ),
    ),
  );
};

/**
 * Computes `ath`: the base64url SHA-256 hash of the ASCII access token.
 */
const accessTokenHash = (accessToken: string): Effect.Effect<string> =>
  Effect.promise(async () => {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken));
    return base64url.encode(new Uint8Array(digest));
  });

/**
 * Normalizes an HTTP URI for comparison: lowercase scheme and host, no default port, no query or
 * fragment. Returns `undefined` for anything that isn't an absolute `http` or `https` URI.
 */
export const normalizeHttpUri = (uri: string): string | undefined => {
  const parsed = URL.parse(uri);
  if (parsed === null || (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')) {
    return undefined;
  }

  return `${parsed.protocol}//${parsed.host}${normalizePercentEncoding(parsed.pathname)}`;
};

/**
 * Normalizes a proof's `htu` like `normalizeHttpUri`, but returns `undefined` when it carries
 * userinfo, a query or a fragment, which RFC 9449 §4.2 and RFC 9110 §4.2.4 rule out.
 */
const normalizeProofUri = (htu: string): string | undefined => {
  const parsed = URL.parse(htu);
  if (
    parsed === null ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    htu.includes('?') ||
    htu.includes('#')
  ) {
    return undefined;
  }

  return normalizeHttpUri(htu);
};

/**
 * Applies RFC 3986 §6.2.2 percent-encoding normalization: decodes escapes of unreserved characters
 * and uppercases the hex digits of the rest, so `%6Dcp` and `mcp` compare equal while `%2F` stays
 * distinct from `/`.
 */
const normalizePercentEncoding = (path: string): string =>
  path.replaceAll(PERCENT_ESCAPE_PATTERN, (escape: string) => {
    const char = String.fromCodePoint(Number.parseInt(escape.slice(1), 16));
    return UNRESERVED_CHAR_PATTERN.test(char) ? char : escape.toUpperCase();
  });

/**
 * Returns `value` when it is a non-negative integer, and throws otherwise.
 */
const validateSeconds = (value: number, label: string): number => {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${label} must be a non-negative integer number of seconds.`);
  }

  return value;
};

/**
 * Fails with an `invalid_dpop_proof` error.
 */
const invalidProof = (reason: string): Effect.Effect<never, DPoPProofError> =>
  Effect.fail(new DPoPProofError({ code: 'invalid_dpop_proof', reason }));

/**
 * Builds a `temporarily_unavailable` error.
 */
const unavailable = (reason: string): DPoPProofError =>
  new DPoPProofError({ code: 'temporarily_unavailable', reason });
