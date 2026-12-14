import type { JWK } from 'jose';

import { Effect, Exit } from 'effect';
import { Tool, Toolkit } from 'effect/ai';
import { TestClock } from 'effect/testing';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { beforeAll, describe, expect, it } from 'vite-plus/test';

import type { DPoPClientKey } from './dpop.fixture.ts';
import type { DPoPConfig } from './dpop.ts';
import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import { buildAuthPolicy } from './auth-policy.ts';
import { checkProofOfPossession } from './dpop-request.ts';
import {
  accessTokenHash,
  createDPoPClientKey,
  makeDPoPToolCallRequest,
  mintDPoPProof,
} from './dpop.fixture.ts';
import { makeMemoryDPoPReplayCache, resolveDPoPConfig, verifyDPoPProof } from './dpop.ts';
import {
  createSigningMaterial,
  createTestMcpHandler,
  makeToolCallRequest,
  mintToken,
  TEST_RESOURCE,
} from './mcp-auth.fixture.ts';
import * as McpAuth from './mcp-auth.ts';

const HTTP_OK = 200;
const HTTP_UNAUTHORIZED = 401;
const HTTP_SERVICE_UNAVAILABLE = 503;
const IAT = 1_000_000;
const MS_PER_SECOND = 1000;
const MAX_AGE = 60;
const TOKEN = 'access-token';
const NONCE = 'n1';

let client: DPoPClientKey;
let material: TestSigningMaterial;

beforeAll(async () => {
  [client, material] = await Promise.all([createDPoPClientKey(), createSigningMaterial()]);
});

/**
 * Signs proof claims with an arbitrary key, algorithm and embedded JWK.
 */
const signProof = async (
  signing: { readonly alg: string; readonly jwk: JWK; readonly key: CryptoKey | Uint8Array },
  claims: Readonly<Record<string, number | string>> = {},
) =>
  new SignJWT({
    jti: crypto.randomUUID(),
    htm: 'POST',
    htu: TEST_RESOURCE,
    iat: IAT,
    ath: await accessTokenHash(TOKEN),
    ...claims,
  })
    .setProtectedHeader({ alg: signing.alg, typ: 'dpop+jwt', jwk: signing.jwk })
    .sign(signing.key);

/**
 * Verifies `proof` for `TOKEN` bound to `thumbprint`, with the Effect clock at `nowSeconds`.
 */
const verify = (
  proof: string,
  thumbprint: string,
  options: {
    readonly config?: DPoPConfig;
    readonly nowSeconds?: number;
    readonly uri?: string;
  } = {},
) =>
  Effect.runPromiseExit(
    Effect.gen(function* () {
      yield* TestClock.setTime((options.nowSeconds ?? IAT) * MS_PER_SECOND);
      return yield* verifyDPoPProof(
        {
          proof,
          accessToken: TOKEN,
          expectedThumbprint: thumbprint,
          method: 'POST',
          uri: options.uri ?? TEST_RESOURCE,
        },
        resolveDPoPConfig(options.config ?? {}),
      );
    }).pipe(Effect.provide(TestClock.layer())),
  );

describe('verifyDPoPProof', () => {
  it('rejects a symmetric key and a private JWK, each otherwise valid and bound', async () => {
    const own = { alg: 'ES256', jwk: client.publicJwk, key: client.privateKey };
    const hmac = { kty: 'oct', k: 'c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA' };
    const rsa = await generateKeyPair('RS256', { extractable: true });
    const rsaPrivate = await exportJWK(rsa.privateKey);
    const { d: _d, ...rsaCrtOnly } = rsaPrivate;
    const cases = [
      [own, client.thumbprint, true],
      [
        {
          alg: 'HS256',
          jwk: hmac,
          key: new TextEncoder().encode('secret-secret-secret-secret-sec'),
        },
        await calculateJwkThumbprint(hmac, 'sha256'),
        false,
      ],
      [
        { alg: 'RS256', jwk: rsaPrivate, key: rsa.privateKey },
        await calculateJwkThumbprint(rsaPrivate, 'sha256'),
        false,
      ],
      [
        { alg: 'RS256', jwk: rsaCrtOnly, key: rsa.privateKey },
        await calculateJwkThumbprint(rsaCrtOnly, 'sha256'),
        false,
      ],
    ] as const;
    const exits = await Promise.all(
      cases.map(async ([signing, thumbprint]) => verify(await signProof(signing, {}), thumbprint)),
    );
    expect(exits.map(Exit.isSuccess)).toEqual(cases.map(([, , accepted]) => accepted));
  });

  it('rejects an asymmetric algorithm left out of dpop.algorithms', async () => {
    const rsa = await generateKeyPair('RS256', { extractable: true });
    const rsaPublic = await exportJWK(rsa.publicKey);
    const proof = await signProof({ alg: 'RS256', jwk: rsaPublic, key: rsa.privateKey });
    const thumbprint = await calculateJwkThumbprint(rsaPublic, 'sha256');
    const exits = await Promise.all([
      verify(proof, thumbprint, { config: { algorithms: ['ES256', 'RS256'] } }),
      verify(proof, thumbprint, { config: { algorithms: ['ES256'] } }),
    ]);
    expect(exits.map(Exit.isSuccess)).toEqual([true, false]);
  });

  it('checks exp with the Effect clock and accepts equivalent percent-encodings in htu', async () => {
    const own = { alg: 'ES256', jwk: client.publicJwk, key: client.privateKey };
    const validProof = await signProof(own, { exp: IAT + 30 });
    const expiredProof = await signProof(own, { exp: IAT + 5 });
    const equivalentUriProof = await signProof(own, { htu: 'https://MCP.example.test:443/%6Dcp' });
    const encodedSlashProof = await signProof(own, { htu: 'https://mcp.example.test/m%2Fcp' });
    const exits = await Promise.all([
      verify(validProof, client.thumbprint, { nowSeconds: IAT + 10 }),
      verify(expiredProof, client.thumbprint, { nowSeconds: IAT + 10 }),
      verify(equivalentUriProof, client.thumbprint),
      verify(encodedSlashProof, client.thumbprint, {
        uri: 'https://mcp.example.test/m/cp',
      }),
    ]);
    expect(exits.map(Exit.isSuccess)).toEqual([true, false, true, false]);
  });

  it('hands the replay cache an integer deadline after the last second the proof is accepted', async () => {
    const deadlines: Array<number> = [];
    const replayCache = {
      remember: (_key: string, expiresAtSeconds: number) =>
        Effect.sync(() => deadlines.push(expiresAtSeconds) > 0),
    };
    const own = { alg: 'ES256', jwk: client.publicJwk, key: client.privateKey };
    const proof = await signProof(own, { iat: IAT + 0.5 });
    const exit = await verify(proof, client.thumbprint, { config: { replayCache } });
    expect(Exit.isSuccess(exit)).toBe(true);
    expect(deadlines).toEqual([IAT + MAX_AGE + 1]);
  });
});

/**
 * Runs `effect` with the Effect clock at `seconds`.
 */
const at = (seconds: number, effect: Effect.Effect<boolean>) =>
  Effect.runPromiseExit(
    Effect.gen(function* () {
      yield* TestClock.setTime(seconds * MS_PER_SECOND);
      return yield* effect;
    }).pipe(Effect.provide(TestClock.layer())),
  );

describe('makeMemoryDPoPReplayCache', () => {
  it('frees entries at their deadline and refuses new ones while full', async () => {
    const cache = makeMemoryDPoPReplayCache({ maxEntries: 1 });
    const results = [
      await at(IAT, cache.remember('a', IAT + 2)),
      await at(IAT + 1, cache.remember('a', IAT + 3)),
      await at(IAT + 1, cache.remember('b', IAT + 3)),
      await at(IAT + 2, cache.remember('b', IAT + 4)),
    ];
    expect(results.map((exit) => (Exit.isSuccess(exit) ? exit.value : 'full'))).toEqual([
      true,
      false,
      'full',
      true,
    ]);
  });
});

describe('DPoP request handling', () => {
  it('answers 503 when the nonce service fails before the handler, and keeps the result after it', async () => {
    const broken = {
      current: Effect.die(new Error('nonce service down')),
      isValid: (value: string) => Effect.succeed(value === NONCE),
    };
    const web = createTestMcpHandler({ material, dpop: { nonce: broken } });
    try {
      const token = await mintToken(material, { cnfJkt: client.thumbprint });
      const proofWithoutNonce = await mintDPoPProof(client, { accessToken: token });
      const proofWithNonce = await mintDPoPProof(client, { accessToken: token, nonce: NONCE });
      const [withoutNonce, withNonce] = await Promise.all([
        web.handler(
          makeDPoPToolCallRequest({
            toolName: 'whoami',
            token,
            proof: proofWithoutNonce,
          }),
        ),
        web.handler(
          makeDPoPToolCallRequest({
            toolName: 'whoami',
            token,
            proof: proofWithNonce,
          }),
        ),
      ]);
      expect([withoutNonce.status, withNonce.status]).toEqual([HTTP_SERVICE_UNAVAILABLE, HTTP_OK]);
    } finally {
      await web.dispose();
    }
  });

  it('marks responses carrying a nonce no-store', async () => {
    const nonce = {
      current: Effect.succeed(NONCE),
      isValid: (value: string) => Effect.succeed(value === NONCE),
    };
    const web = createTestMcpHandler({ material, dpop: { nonce } });
    try {
      const token = await mintToken(material, { cnfJkt: client.thumbprint });
      const response = await web.handler(
        makeDPoPToolCallRequest({
          toolName: 'whoami',
          token,
          proof: await mintDPoPProof(client, { accessToken: token, nonce: NONCE }),
        }),
      );
      expect(response.headers.get('cache-control')).toBe('no-store');
    } finally {
      await web.dispose();
    }
  });

  it('challenges only with DPoP for a McpAuth.DPoP tool, with no token or an expired Bearer token', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const expired = await mintToken(material, { expiresInSeconds: -60 });
      const responses = await Promise.all([
        web.handler(makeToolCallRequest({ toolName: 'sign_document' })),
        web.handler(makeToolCallRequest({ toolName: 'sign_document', token: expired })),
        web.handler(makeToolCallRequest({ toolName: 'whoami' })),
      ]);
      expect(responses.map((response) => response.status)).toEqual([
        HTTP_UNAUTHORIZED,
        HTTP_UNAUTHORIZED,
        HTTP_UNAUTHORIZED,
      ]);
      const schemes = responses.map((response) =>
        (response.headers.get('www-authenticate') ?? '').match(/(?:^|, )(Bearer|DPoP) /gu),
      );
      expect(
        schemes.map((found) => found?.map((scheme) => scheme.replace(', ', '').trim())),
      ).toEqual([['DPoP'], ['DPoP'], ['Bearer', 'DPoP']]);
    } finally {
      await web.dispose();
    }
  });
});

describe('checkProofOfPossession', () => {
  it('drops a thumbprint a token verifier set on a Bearer principal', async () => {
    const principal = {
      subject: 'user-1',
      clientId: 'client-1',
      audience: TEST_RESOURCE,
      scopes: [],
      jti: null,
      issuer: 'https://auth.example.test',
      expiresAt: IAT + MAX_AGE,
      rawToken: TOKEN,
      claims: {},
      dpopKeyThumbprint: 'forged',
    };
    const input = {
      scheme: 'Bearer',
      token: TOKEN,
      proof: undefined,
      method: 'POST',
      path: '/mcp',
      toolRequiresDPoP: false,
    } as const;
    const context = {
      origin: new URL(TEST_RESOURCE).origin,
      metadataUrl: `${TEST_RESOURCE}/metadata`,
      resource: TEST_RESOURCE,
      logger: undefined,
    };
    const outcomes = await Promise.all(
      [undefined, resolveDPoPConfig({})].map((dpop) =>
        Effect.runPromise(checkProofOfPossession(principal, input, { ...context, dpop })),
      ),
    );
    expect(
      outcomes.map(
        (outcome) => outcome.ok && Object.hasOwn(outcome.principal, 'dpopKeyThumbprint'),
      ),
    ).toEqual([false, false]);
    expect(outcomes.map((outcome) => outcome.ok)).toEqual([true, true]);
  });
});

describe('DPoP settings from JavaScript callers', () => {
  it('rejects an unset McpAuth.DPoP annotation and a non-boolean dpop.required', () => {
    const unset: true | undefined = undefined;
    expect(() =>
      buildAuthPolicy({
        dpop: {},
        toolkits: [Toolkit.make(Tool.make('write').annotate(McpAuth.DPoP, unset))],
      }),
    ).toThrow('must be true');
    // @ts-expect-error -- required is a boolean, not an environment string.
    expect(() => resolveDPoPConfig({ required: 'true' })).toThrow('must be a boolean');
  });
});
