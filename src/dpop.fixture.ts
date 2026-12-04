import type { CryptoKey, JWK } from 'jose';

import { base64url, calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from 'jose';

import { makeToolCallRequest, TEST_RESOURCE } from './mcp-auth.fixture.ts';

/**
 * Milliseconds per second.
 */
const MS_PER_SECOND = 1000;

/**
 * A client's DPoP key pair and the RFC 7638 thumbprint its tokens are bound to.
 */
export type DPoPClientKey = {
  /**
   * Private key signing proofs.
   */
  readonly privateKey: CryptoKey;

  /**
   * Public JWK embedded in proofs.
   */
  readonly publicJwk: JWK;

  /**
   * SHA-256 JWK thumbprint, the token's `cnf.jkt`.
   */
  readonly thumbprint: string;
};

/**
 * Overrides for a test DPoP proof. Every field defaults to a valid value.
 */
export type DPoPProofOptions = {
  /**
   * Access token whose hash goes in `ath`.
   */
  readonly accessToken: string;

  /**
   * `htm` claim. Defaults to `POST`.
   */
  readonly method?: string | undefined;

  /**
   * `htu` claim. Defaults to `TEST_RESOURCE`.
   */
  readonly uri?: string | undefined;

  /**
   * Offset of `iat` from now, in seconds.
   */
  readonly iatOffsetSeconds?: number | undefined;

  /**
   * `jti` claim. Defaults to a random UUID.
   */
  readonly jti?: string | undefined;

  /**
   * Optional `nonce` claim.
   */
  readonly nonce?: string | undefined;

  /**
   * `typ` header. Defaults to `dpop+jwt`.
   */
  readonly typ?: string | undefined;

  /**
   * `ath` claim override.
   */
  readonly ath?: string | undefined;
};

/**
 * Generates an ES256 DPoP key pair for a test client.
 */
export const createDPoPClientKey = async (): Promise<DPoPClientKey> => {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  return { privateKey, publicJwk, thumbprint: await calculateJwkThumbprint(publicJwk, 'sha256') };
};

/**
 * Returns the base64url SHA-256 hash of `accessToken`, the `ath` claim value.
 */
export const accessTokenHash = async (accessToken: string): Promise<string> => {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken));
  return base64url.encode(new Uint8Array(digest));
};

/**
 * Signs a DPoP proof with `key`.
 */
export const mintDPoPProof = async (
  key: DPoPClientKey,
  options: DPoPProofOptions,
): Promise<string> => {
  const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
  return new SignJWT({
    jti: options.jti ?? crypto.randomUUID(),
    htm: options.method ?? 'POST',
    htu: options.uri ?? TEST_RESOURCE,
    iat: nowSeconds + (options.iatOffsetSeconds ?? 0),
    ath: options.ath ?? (await accessTokenHash(options.accessToken)),
    nonce: options.nonce,
  })
    .setProtectedHeader({ alg: 'ES256', typ: options.typ ?? 'dpop+jwt', jwk: key.publicJwk })
    .sign(key.privateKey);
};

/**
 * Builds a `tools/call` request authenticated with `Authorization: DPoP` and an optional proof.
 */
export const makeDPoPToolCallRequest = (options: {
  readonly toolName: string;
  readonly token: string;
  readonly proof: string | undefined;
}): Request => {
  const request = makeToolCallRequest({ toolName: options.toolName });
  request.headers.set('authorization', `DPoP ${options.token}`);
  if (options.proof !== undefined) {
    request.headers.set('dpop', options.proof);
  }

  return request;
};
