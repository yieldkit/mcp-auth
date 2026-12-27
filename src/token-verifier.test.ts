import { Cause, Effect, Exit, Layer, Option, Predicate } from 'effect';
import { HttpRouter, HttpServer, HttpServerResponse } from 'effect/http';
import { SignJWT } from 'jose';
import { beforeAll, describe, expect, it, vi } from 'vite-plus/test';

import type { TestSigningMaterial } from './mcp-auth.fixture.ts';
import type { McpTokenVerificationError } from './token-verifier.ts';

import { makeMcpAuthMiddleware } from './http-middleware.ts';
import {
  createSigningMaterial,
  mintToken,
  TEST_CLIENT_ID,
  TEST_ISSUER,
  TEST_KEY_ID,
  TEST_RESOURCE,
  TEST_SUBJECT,
} from './mcp-auth.fixture.ts';
import { McpOptionalPrincipal } from './mcp-principal.ts';
import { makeJwtTokenVerifier } from './token-verifier.ts';

const HTTP_OK = 200;
const HTTP_NOT_FOUND = 404;
const HTTP_SERVICE_UNAVAILABLE = 503;
const EXPIRED_TOKEN_OFFSET_SECONDS = -60;
const VALID_TTL_SECONDS = 300;
const MS_PER_SECOND = 1000;
const NEGATIVE_CLOCK_TOLERANCE = -5;
const INVALID_NUMERIC_JTI = 12_345;

let material: TestSigningMaterial;
let untrustedMaterial: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
  untrustedMaterial = await createSigningMaterial();
});

const failingIntrospect = (): Effect.Effect<boolean> =>
  Effect.promise(() => Promise.reject(new Error('introspection service unreachable')));

const inspectTokenFailure = (exit: Exit.Exit<unknown, McpTokenVerificationError>) => {
  if (!Exit.isFailure(exit)) {
    return { isFailure: false, hasDies: false, code: undefined };
  }

  const error = Cause.squash(exit.cause);
  const code =
    Predicate.isTagged(error, 'McpTokenVerificationError') &&
    'code' in error &&
    typeof error.code === 'string'
      ? error.code
      : undefined;
  return {
    isFailure: true,
    hasDies: Cause.hasDies(exit.cause),
    code,
  };
};

const resolveFetchUrl = (input: string | URL | Request): string => {
  if (typeof input === 'string') {
    return input;
  }

  if (input instanceof URL) {
    return input.href;
  }

  return input.url;
};

describe('makeJwtTokenVerifier', () => {
  it('verifies a valid RFC 9068 at+jwt access token and returns McpPrincipalData', async () => {
    const verifier = makeJwtTokenVerifier({
      issuer: TEST_ISSUER,
      audience: `${TEST_RESOURCE}/`,
      localJwks: material.jwks,
    });
    const token = await mintToken(material, { scope: 'notes:read notes:write', jti: 'jti_ok_1' });
    const principal = await Effect.runPromise(verifier(token));
    expect(principal.subject).toBe(TEST_SUBJECT);
    expect(principal.clientId).toBe(TEST_CLIENT_ID);
    expect(principal.audience).toBe(TEST_RESOURCE);
    expect(principal.scopes).toEqual(['notes:read', 'notes:write']);
    expect(principal.jti).toBe('jti_ok_1');
    expect(principal.issuer).toBe(TEST_ISSUER);
    expect(principal.rawToken).toBe(token);
  });

  it('rejects bad signatures, wrong issuer/audience/typ, expired or missing exp, missing sub/client_id, and malformed claims as typed invalid_token', async () => {
    const verifier = makeJwtTokenVerifier({
      issuer: TEST_ISSUER,
      audience: TEST_RESOURCE,
      localJwks: material.jwks,
    });
    const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
    const validToken = await mintToken(material);
    const [headerPart, payloadPart, signaturePart] = validToken.split('.');
    const firstChar = signaturePart?.startsWith('A') ? 'B' : 'A';
    const tamperedToken = `${headerPart}.${payloadPart}.${firstChar}${signaturePart?.slice(1)}`;
    const missingExpToken = await new SignJWT({ client_id: TEST_CLIENT_ID, scope: 'notes:read' })
      .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: TEST_KEY_ID })
      .setIssuer(TEST_ISSUER)
      .setAudience(TEST_RESOURCE)
      .setSubject(TEST_SUBJECT)
      .sign(material.privateKey);
    const missingSubToken = await new SignJWT({ client_id: TEST_CLIENT_ID, scope: 'notes:read' })
      .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: TEST_KEY_ID })
      .setIssuer(TEST_ISSUER)
      .setAudience(TEST_RESOURCE)
      .setExpirationTime(nowSeconds + VALID_TTL_SECONDS)
      .sign(material.privateKey);
    const nonStringScopeToken = await new SignJWT({
      client_id: TEST_CLIENT_ID,
      scope: ['notes:read'],
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: TEST_KEY_ID })
      .setIssuer(TEST_ISSUER)
      .setAudience(TEST_RESOURCE)
      .setSubject(TEST_SUBJECT)
      .setExpirationTime(nowSeconds + VALID_TTL_SECONDS)
      .sign(material.privateKey);
    const nonStringJtiEntries: Array<readonly [string, string | number]> = [
      ['client_id', TEST_CLIENT_ID],
      ['scope', 'notes:read'],
      ['jti', INVALID_NUMERIC_JTI],
    ];
    const nonStringJtiToken = await new SignJWT(Object.fromEntries(nonStringJtiEntries))
      .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: TEST_KEY_ID })
      .setIssuer(TEST_ISSUER)
      .setAudience(TEST_RESOURCE)
      .setSubject(TEST_SUBJECT)
      .setExpirationTime(nowSeconds + VALID_TTL_SECONDS)
      .sign(material.privateKey);
    const cases = await Promise.all([
      mintToken(untrustedMaterial),
      Promise.resolve(tamperedToken),
      mintToken(material, { issuer: 'https://other-idp.example.test' }),
      mintToken(material, { audience: 'https://other.example.test/mcp' }),
      mintToken(material, { audience: [TEST_RESOURCE] }),
      mintToken(material, { audience: [TEST_RESOURCE, 'https://other.example.test/mcp'] }),
      mintToken(material, { typ: 'JWT' }),
      mintToken(material, { expiresInSeconds: EXPIRED_TOKEN_OFFSET_SECONDS }),
      mintToken(material, { subject: '' }),
      mintToken(material, { clientId: '' }),
      Promise.resolve(missingExpToken),
      Promise.resolve(missingSubToken),
      Promise.resolve(nonStringScopeToken),
      Promise.resolve(nonStringJtiToken),
    ]);
    const exits = await Promise.all(cases.map((token) => Effect.runPromiseExit(verifier(token))));
    for (const exit of exits) {
      expect(inspectTokenFailure(exit)).toEqual({
        isFailure: true,
        hasDies: false,
        code: 'invalid_token',
      });
    }
  });

  it('rejects negative or non-finite clockToleranceSeconds at construction', () => {
    for (const badTolerance of [NEGATIVE_CLOCK_TOLERANCE, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        makeJwtTokenVerifier({
          issuer: TEST_ISSUER,
          audience: TEST_RESOURCE,
          localJwks: material.jwks,
          clockToleranceSeconds: badTolerance,
        }),
      ).toThrow(RangeError);
    }
  });

  it('maps remote JWKS outages and fetch errors to 503 without leaking internal diagnostics', async () => {
    const internalDiagnostic = 'internal-proxy-10.0.4.22: maintenance window A';
    const outageFetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('upstream down', { status: HTTP_SERVICE_UNAVAILABLE }));
    const outageMiddleware = makeMcpAuthMiddleware({
      resource: TEST_RESOURCE,
      authorizationServer: TEST_ISSUER,
      toolkits: [],
    });
    const outageWeb = HttpRouter.toWebHandler(
      HttpRouter.add('GET', '/mcp', HttpServerResponse.text('ok')).pipe(
        Layer.provide(outageMiddleware.layer),
        Layer.provide(HttpServer.layerServices),
      ),
      { disableLogger: true },
    );
    try {
      const token = await mintToken(material);
      const outageResponse = await outageWeb.handler(
        new Request(TEST_RESOURCE, {
          method: 'GET',
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(outageResponse.status).toBe(HTTP_SERVICE_UNAVAILABLE);
      expect(outageResponse.headers.get('cache-control')).toBe('no-store');
    } finally {
      outageFetch.mockRestore();
      await outageWeb.dispose();
    }

    const errorFetch = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error(internalDiagnostic));
    const errorMiddleware = makeMcpAuthMiddleware({
      resource: TEST_RESOURCE,
      authorizationServer: TEST_ISSUER,
      toolkits: [],
    });
    const errorWeb = HttpRouter.toWebHandler(
      HttpRouter.add('GET', '/mcp', HttpServerResponse.text('ok')).pipe(
        Layer.provide(errorMiddleware.layer),
        Layer.provide(HttpServer.layerServices),
      ),
      { disableLogger: true },
    );
    try {
      const token = await mintToken(material);
      const errorResponse = await errorWeb.handler(
        new Request(TEST_RESOURCE, {
          method: 'GET',
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(errorResponse.status).toBe(HTTP_SERVICE_UNAVAILABLE);
      const bodyText = await errorResponse.text();
      expect(bodyText).not.toContain(internalDiagnostic);
      expect(errorResponse.headers.get('www-authenticate') ?? '').not.toContain(internalDiagnostic);
    } finally {
      errorFetch.mockRestore();
      await errorWeb.dispose();
    }
  });

  it('converts introspect transport defects into typed temporarily_unavailable (503)', async () => {
    const verifier = makeJwtTokenVerifier({
      issuer: TEST_ISSUER,
      audience: TEST_RESOURCE,
      localJwks: material.jwks,
      introspect: failingIntrospect,
    });
    const token = await mintToken(material);
    const exit = await Effect.runPromiseExit(verifier(token));
    expect(inspectTokenFailure(exit)).toEqual({
      isFailure: true,
      hasDies: false,
      code: 'temporarily_unavailable',
    });

    const authMiddleware = makeMcpAuthMiddleware({
      resource: TEST_RESOURCE,
      authorizationServer: TEST_ISSUER,
      toolkits: [],
      verifier,
    });
    const web = HttpRouter.toWebHandler(
      HttpRouter.add('GET', '/mcp', HttpServerResponse.text('ok')).pipe(
        Layer.provide(authMiddleware.layer),
        Layer.provide(HttpServer.layerServices),
      ),
      { disableLogger: true },
    );
    try {
      const response = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'GET',
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(response.status).toBe(HTTP_SERVICE_UNAVAILABLE);
    } finally {
      await web.dispose();
    }
  });

  it('derives a path-preserving default JWKS URL for path-prefixed issuers', async () => {
    const requestedUrls: Array<string> = [];
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation((input: string | URL | Request) => {
        const href = resolveFetchUrl(input);
        requestedUrls.push(href);
        if (href === 'https://idp.example.test/tenants/acme/jwks') {
          return Promise.resolve(Response.json(material.jwks));
        }

        return Promise.resolve(new Response('Not Found', { status: HTTP_NOT_FOUND }));
      });
    const pathIssuer = 'https://idp.example.test/tenants/acme';
    const authMiddleware = makeMcpAuthMiddleware({
      resource: TEST_RESOURCE,
      authorizationServer: `${pathIssuer}/`,
      toolkits: [],
      requiredScopes: ['notes:read'],
    });
    const route = HttpRouter.add(
      'GET',
      '/mcp',
      Effect.gen(function* () {
        const principal = Option.getOrThrow(yield* McpOptionalPrincipal);
        return HttpServerResponse.jsonUnsafe({ subject: principal.subject });
      }),
    ).pipe(Layer.provide(authMiddleware.layer));
    const web = HttpRouter.toWebHandler(route.pipe(Layer.provide(HttpServer.layerServices)), {
      disableLogger: true,
    });
    try {
      const token = await mintToken(material, { issuer: `${pathIssuer}/`, scope: 'notes:read' });
      const response = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'GET',
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(response.status).toBe(HTTP_OK);
      expect(requestedUrls).toEqual(['https://idp.example.test/tenants/acme/jwks']);
    } finally {
      fetchSpy.mockRestore();
      await web.dispose();
    }
  });
});
