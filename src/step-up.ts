import type { McpPrincipalData } from './mcp-principal.ts';
import type { StepUpRequirement } from './tool-annotations.ts';

import { deduplicateStrings } from './auth-policy.ts';

/**
 * Seconds an `auth_time` claim may lie in the future, to absorb clock skew between the
 * authorization server and this server. A later `auth_time` never satisfies `maxAge`.
 */
const AUTH_TIME_CLOCK_SKEW_SECONDS = 60;

/**
 * Step-up parameters of one `insufficient_user_authentication` challenge.
 */
export type StepUpChallenge = {
  /**
   * `acr` values the new token may carry, or `undefined` when no tool restricts `acr`.
   */
  readonly acrValues: ReadonlyArray<string> | undefined;

  /**
   * Maximum authentication age in seconds, or `undefined` when no tool sets one.
   */
  readonly maxAge: number | undefined;
};

/**
 * Returns `true` when the token's `acr` claim is one of `stepUp.acrValues` and its `auth_time`
 * claim is no older than `stepUp.maxAge` seconds (each check applies only when configured). An
 * `auth_time` more than a minute in the future fails, so a clock that runs ahead or a timestamp in
 * milliseconds can't satisfy `maxAge` for the token's whole lifetime.
 */
export const satisfiesStepUp = (
  principal: McpPrincipalData,
  stepUp: StepUpRequirement,
  nowSeconds: number,
): boolean => {
  if (stepUp.acrValues !== undefined) {
    const acr = principal.claims['acr'];
    if (typeof acr !== 'string' || !stepUp.acrValues.includes(acr)) {
      return false;
    }
  }

  if (stepUp.maxAge !== undefined) {
    const authTime = principal.claims['auth_time'];
    if (typeof authTime !== 'number' || !Number.isFinite(authTime)) {
      return false;
    }

    const age = nowSeconds - authTime;
    return age >= -AUTH_TIME_CLOCK_SKEW_SECONDS && age <= stepUp.maxAge;
  }

  return true;
};

/**
 * Builds the step-up `scope` challenge list by combining scopes already held by `principal` with
 * the newly required scopes so re-authorization preserves existing grants.
 */
export const combineStepUpScopes = (
  principal: McpPrincipalData,
  requiredScopes: ReadonlyArray<string>,
): ReadonlyArray<string> => deduplicateStrings([...principal.scopes, ...requiredScopes]);

/**
 * Merges the step-up requirements of every tool a request calls into the one challenge a client can
 * satisfy with a single new token: the `acr` values every requirement accepts and the smallest
 * `maxAge`. When no `acr` value is accepted by all of them, the first requirement's values are
 * advertised, since no single token can satisfy the request anyway.
 */
export const mergeStepUps = (stepUps: ReadonlyArray<StepUpRequirement>): StepUpChallenge => {
  let acrValues: ReadonlyArray<string> | undefined;
  let maxAge: number | undefined;
  for (const stepUp of stepUps) {
    if (stepUp.acrValues !== undefined) {
      const accepted = stepUp.acrValues;
      const shared: ReadonlyArray<string> =
        acrValues === undefined ? accepted : acrValues.filter((acr) => accepted.includes(acr));
      acrValues = shared.length > 0 ? shared : (acrValues ?? accepted);
    }

    if (stepUp.maxAge !== undefined) {
      maxAge = maxAge === undefined ? stepUp.maxAge : Math.min(maxAge, stepUp.maxAge);
    }
  }

  return { acrValues, maxAge };
};
