import { Effect, Exit } from 'effect';
import { HttpServerResponse } from 'effect/http';

import type { DPoPNonceProvider, ResolvedDPoPConfig } from './dpop.ts';
import type { McpAuthLogger } from './logger.ts';
import type { McpPrincipalData } from './mcp-principal.ts';
import type { ChallengeScheme, DPoPChallengeOptions } from './www-authenticate.ts';

import { confirmationThumbprint, verifyDPoPProof } from './dpop.ts';
import { serviceUnavailableResponse } from './http-request.ts';
import { emitAuthLog } from './logger.ts';
import { unauthorizedResponse } from './www-authenticate.ts';

/**
 * Server-wide facts the DPoP checks of a request need.
 */
export type DPoPRequestContext = {
  /**
   * Validated DPoP settings, or `undefined` when DPoP is off.
   */
  readonly dpop: ResolvedDPoPConfig | undefined;

  /**
   * Public origin of the MCP resource, from `config.resource`. Proof `htu` values are compared with
   * this origin plus the request path, so a proxy that rewrites the host doesn't break them.
   */
  readonly origin: string;

  /**
   * RFC 9728 metadata URL advertised in challenges.
   */
  readonly metadataUrl: string;

  /**
   * Resource URI attached to log events.
   */
  readonly resource: string;

  /**
   * Optional explicit logger.
   */
  readonly logger: McpAuthLogger | undefined;
};

/**
 * One request's token and proof.
 */
export type DPoPRequestInput = {
  /**
   * Scheme the access token was sent with.
   */
  readonly scheme: ChallengeScheme;

  /**
   * Raw access token.
   */
  readonly token: string;

  /**
   * Value of the `DPoP` request header.
   */
  readonly proof: string | undefined;

  /**
   * HTTP method of the request.
   */
  readonly method: string;

  /**
   * Request path without query string.
   */
  readonly path: string;

  /**
   * Whether a tool the request calls is annotated `McpAuth.DPoP`.
   */
  readonly toolRequiresDPoP: boolean;
};

/**
 * Outcome of the DPoP checks: the principal with its verified key thumbprint, or the response to
 * send instead.
 */
export type DPoPOutcome =
  | { readonly ok: true; readonly principal: McpPrincipalData }
  | { readonly ok: false; readonly response: HttpServerResponse.HttpServerResponse };

/**
 * Returns the challenges a `401` or `403` should carry, given the scheme the client used (or
 * `undefined` when it sent no token). Without DPoP this is a single `Bearer` challenge. When DPoP
 * is required, or a called tool is annotated `McpAuth.DPoP`, only `DPoP`. Otherwise the scheme the
 * client used, or both when it sent none.
 */
export const challengeFor = (
  dpop: ResolvedDPoPConfig | undefined,
  presented: ChallengeScheme | undefined,
  toolRequiresDPoP: boolean,
): DPoPChallengeOptions | undefined => {
  if (dpop === undefined) {
    return undefined;
  }

  if (dpop.required || toolRequiresDPoP || presented === 'DPoP') {
    return { schemes: ['DPoP'], algorithms: dpop.algorithms };
  }

  return {
    schemes: presented === 'Bearer' ? ['Bearer'] : ['Bearer', 'DPoP'],
    algorithms: dpop.algorithms,
  };
};

/**
 * Checks proof of possession for a verified access token:
 *
 * - `DPoP` scheme: the token must carry `cnf.jkt` and the request a valid proof for that key.
 * - `Bearer` scheme with DPoP on: rejected when the token is DPoP-bound (RFC 9449 §7.2), when DPoP is
 *   required, or when a called tool is annotated `McpAuth.DPoP`.
 * - DPoP off: `Bearer` tokens pass; the `DPoP` scheme never reaches here.
 *
 * The principal's `dpopKeyThumbprint` is always replaced by the verified thumbprint or removed.
 */
export const checkProofOfPossession = (
  principal: McpPrincipalData,
  input: DPoPRequestInput,
  context: DPoPRequestContext,
): Effect.Effect<DPoPOutcome> =>
  Effect.gen(function* () {
    const { dpop } = context;
    // Never pass on a thumbprint a token verifier set: only a verified proof sets it.
    const { dpopKeyThumbprint: _unverified, ...bearerPrincipal } = principal;
    if (dpop === undefined) {
      return { ok: true, principal: bearerPrincipal };
    }

    const boundThumbprint = confirmationThumbprint(principal.claims);
    if (input.scheme === 'Bearer') {
      if (boundThumbprint !== undefined) {
        return yield* reject(context, input, {
          error: 'invalid_token',
          reason: 'A DPoP-bound access token must be sent with the DPoP scheme.',
        });
      }

      if (dpop.required || input.toolRequiresDPoP) {
        return yield* reject(context, input, {
          error: 'invalid_token',
          reason: 'This operation requires a DPoP-bound access token.',
        });
      }

      return { ok: true, principal: bearerPrincipal };
    }

    if (boundThumbprint === undefined) {
      return yield* reject(context, input, {
        error: 'invalid_token',
        reason: 'Access token is not DPoP-bound.',
      });
    }

    if (input.proof === undefined) {
      return yield* reject(context, input, {
        error: 'invalid_dpop_proof',
        reason: 'DPoP proof is required.',
      });
    }

    const verified = yield* Effect.result(
      verifyDPoPProof(
        {
          proof: input.proof,
          accessToken: input.token,
          expectedThumbprint: boundThumbprint,
          method: input.method,
          uri: `${context.origin}${input.path}`,
        },
        dpop,
      ),
    );
    if (verified._tag === 'Success') {
      return { ok: true, principal: { ...principal, dpopKeyThumbprint: verified.success } };
    }

    const { code, reason } = verified.failure;
    if (code === 'temporarily_unavailable') {
      yield* logRejection(context, input, code, reason);
      return { ok: false, response: serviceUnavailableResponse(reason) };
    }

    if (code === 'invalid_dpop_proof' || dpop.nonce === undefined) {
      return yield* reject(context, input, { error: code, reason });
    }

    const nonce = yield* nextNonce(dpop.nonce);
    if (nonce === undefined) {
      const unavailableReason = 'DPoP nonce service is unavailable.';
      yield* logRejection(context, input, 'temporarily_unavailable', unavailableReason);
      return { ok: false, response: serviceUnavailableResponse(unavailableReason) };
    }

    return yield* reject(context, input, { error: code, reason, nonce });
  });

/**
 * Returns the provider's current nonce, or `undefined` when it fails or dies. Callers log the
 * failure and decide how to degrade.
 */
const nextNonce = (provider: DPoPNonceProvider): Effect.Effect<string | undefined> =>
  Effect.map(Effect.exit(Effect.suspend(() => provider.current)), (exit) =>
    Exit.isSuccess(exit) ? exit.value : undefined,
  );

/**
 * Adds the next server nonce to a successful DPoP response (RFC 9449 §8.2) and marks it `no-store`,
 * since a cached response would hand out a stale nonce. The handler has already run, so when the
 * nonce service fails the response is returned unchanged and a warning is logged.
 */
export const attachNextNonce = (
  response: HttpServerResponse.HttpServerResponse,
  principal: McpPrincipalData | undefined,
  context: DPoPRequestContext,
): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
  Effect.gen(function* () {
    const provider = context.dpop?.nonce;
    if (provider === undefined || principal?.dpopKeyThumbprint === undefined) {
      return response;
    }

    const nonce = yield* nextNonce(provider);
    if (nonce === undefined) {
      yield* emitAuthLog(context.logger, 'warn', 'mcp.auth.dpop_nonce_unavailable', {
        resource: context.resource,
      });
      return response;
    }

    return HttpServerResponse.setHeaders(response, {
      'dpop-nonce': nonce,
      'cache-control': 'no-store',
    });
  });

/**
 * Why a request is rejected.
 */
type Rejection = {
  /**
   * Error code of the `DPoP` challenge.
   */
  readonly error: 'invalid_token' | 'invalid_dpop_proof' | 'use_dpop_nonce';

  /**
   * Description sent to the client and logged.
   */
  readonly reason: string;

  /**
   * Nonce for the `DPoP-Nonce` header, on `use_dpop_nonce`.
   */
  readonly nonce?: string | undefined;
};

/**
 * Logs a rejection and builds its `401` with a challenge for the scheme the client should use.
 */
const reject = (
  context: DPoPRequestContext,
  input: DPoPRequestInput,
  rejection: Rejection,
): Effect.Effect<DPoPOutcome> =>
  Effect.gen(function* () {
    const { error, reason, nonce } = rejection;
    yield* logRejection(context, input, error, reason);
    const challenge = challengeFor(context.dpop, 'DPoP', false);
    return {
      ok: false,
      response: unauthorizedResponse({
        resourceMetadataUrl: context.metadataUrl,
        error,
        errorDescription: reason,
        dpop: challenge === undefined ? undefined : { ...challenge, nonce },
      }),
    };
  });

/**
 * Emits the `mcp.auth.dpop_rejected` warning.
 */
const logRejection = (
  context: DPoPRequestContext,
  input: DPoPRequestInput,
  code: string,
  reason: string,
): Effect.Effect<void> =>
  emitAuthLog(context.logger, 'warn', 'mcp.auth.dpop_rejected', {
    resource: context.resource,
    method: input.method,
    path: input.path,
    scheme: input.scheme,
    code,
    reason,
  });
