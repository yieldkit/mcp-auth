import { Cause, Effect, Exit, Layer, Option, Predicate } from 'effect';
import { Tool, Toolkit } from 'effect/ai';
import { HttpRouter, HttpServer, HttpServerResponse } from 'effect/http';
import { SignJWT } from 'jose';
import { beforeAll, describe, expect, it, vi } from 'vite-plus/test';

import type { McpAuthLogFields, McpAuthLogger } from './logger.ts';
import type { TestSigningMaterial } from './mcp-auth.fixture.ts';
import type { McpTokenVerificationError } from './token-verifier.ts';

import { makeMcpAuthMiddleware } from './http-middleware.ts';
import {
  createSigningMaterial,
  TEST_KEY_ID,
  TEST_RESOURCE,
  TEST_SUBJECT,
} from './mcp-auth.fixture.ts';
import * as McpAuth from './mcp-auth.ts';
import { McpOptionalPrincipal } from './mcp-principal.ts';
import { makeOktaTokenVerifier } from './okta-token-verifier.ts';

const OKTA_ISSUER = 'https://dev-123456.okta.test/oauth2/aus1234567890abcdef';
const OKTA_CLIENT_ID = '0oa1234567890abcdef';
const HTTP_OK = 200;
const HTTP_FORBIDDEN = 403;
const HTTP_NOT_FOUND = 404;
const VALID_TOKEN_TTL_SECONDS = 300;
const EXPIRED_TOKEN_OFFSET_SECONDS = -60;
const SLIGHTLY_EXPIRED_OFFSET_SECONDS = -10;
const CLOCK_TOLERANCE_SECONDS = 30;
const MS_PER_SECOND = 1000;

let material: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
});

type MintOktaClaimValue = string | number | ReadonlyArray<string | number>;

type MintOktaTokenOptions = {
  readonly typ?: string | undefined;
  readonly issuer?: string | undefined;
  readonly audience?: string | ReadonlyArray<string> | undefined;
  readonly subject?: string | undefined;
  readonly cid?: MintOktaClaimValue | undefined;
  readonly includeCid?: boolean | undefined;
  readonly scp?: MintOktaClaimValue | undefined;
  readonly includeScp?: boolean | undefined;
  readonly jti?: string | number | undefined;
  readonly expiresInSeconds?: number | undefined;
};

const mintOktaToken = async (
  signingMaterial: TestSigningMaterial,
  options: MintOktaTokenOptions = {},
): Promise<string> => {
  const {
    typ = 'JWT',
    issuer = OKTA_ISSUER,
    audience = TEST_RESOURCE,
    subject = TEST_SUBJECT,
    cid = OKTA_CLIENT_ID,
    includeCid = true,
    scp = ['notes:read'],
    includeScp = true,
    jti,
    expiresInSeconds = VALID_TOKEN_TTL_SECONDS,
  } = options;
  const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
  const entries: Array<readonly [string, MintOktaClaimValue]> = [];
  if (includeCid) {
    entries.push(['cid', cid]);
  }

  if (includeScp) {
    entries.push(['scp', scp]);
  }

  if (jti !== undefined) {
    entries.push(['jti', jti]);
  }

  return new SignJWT(Object.fromEntries(entries))
    .setProtectedHeader({ alg: 'RS256', typ, kid: TEST_KEY_ID })
    .setIssuer(issuer)
    .setAudience(typeof audience === 'string' ? audience : [...audience])
    .setSubject(subject)
    .setIssuedAt(nowSeconds)
    .setExpirationTime(nowSeconds + expiresInSeconds)
    .sign(signingMaterial.privateKey);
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

const inspectOktaFailure = (exit: Exit.Exit<unknown, McpTokenVerificationError>) => {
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

describe('makeOktaTokenVerifier', () => {
  it('verifies a valid Okta access token and maps cid and scp into McpPrincipalData', async () => {
    const verifier = makeOktaTokenVerifier({
      issuer: `${OKTA_ISSUER}/`,
      audience: `${TEST_RESOURCE}/`,
      localJwks: material.jwks,
    });
    const token = await mintOktaToken(material, {
      scp: ['notes:read', 'notes:write'],
      jti: 'AT.okta_jti_1',
    });
    const principal = await Effect.runPromise(verifier(token));
    expect(principal.subject).toBe(TEST_SUBJECT);
    expect(principal.clientId).toBe(OKTA_CLIENT_ID);
    expect(principal.audience).toBe(TEST_RESOURCE);
    expect(principal.scopes).toEqual(['notes:read', 'notes:write']);
    expect(principal.jti).toBe('AT.okta_jti_1');
    expect(principal.issuer).toBe(OKTA_ISSUER);
    expect(principal.rawToken).toBe(token);
  });

  it('accepts an empty scp array and maps it to empty scopes', async () => {
    const verifier = makeOktaTokenVerifier({
      issuer: OKTA_ISSUER,
      audience: TEST_RESOURCE,
      localJwks: material.jwks,
    });
    const token = await mintOktaToken(material, { scp: [] });
    const principal = await Effect.runPromise(verifier(token));
    expect(principal.scopes).toEqual([]);
    expect(principal.jti).toBeNull();
  });

  it('rejects ID tokens, malformed Okta claims, wrong typ, array audience, and expired tokens', async () => {
    const verifier = makeOktaTokenVerifier({
      issuer: OKTA_ISSUER,
      audience: TEST_RESOURCE,
      localJwks: material.jwks,
    });
    const cases = await Promise.all([
      Promise.resolve('   '),
      mintOktaToken(material, { includeCid: false, includeScp: false, audience: OKTA_CLIENT_ID }),
      mintOktaToken(material, { includeCid: false }),
      mintOktaToken(material, { cid: '' }),
      mintOktaToken(material, { includeScp: false }),
      mintOktaToken(material, { scp: 'notes:read notes:write' }),
      mintOktaToken(material, { scp: ['notes:read', 42] }),
      mintOktaToken(material, { scp: ['notes:read', '   '] }),
      mintOktaToken(material, { jti: 12_345 }),
      mintOktaToken(material, { typ: 'at+jwt' }),
      mintOktaToken(material, { audience: 'https://other.example.test/mcp' }),
      mintOktaToken(material, { audience: [TEST_RESOURCE] }),
      mintOktaToken(material, { issuer: 'https://dev-123456.okta.test/oauth2/default' }),
      mintOktaToken(material, { expiresInSeconds: EXPIRED_TOKEN_OFFSET_SECONDS }),
    ]);
    const exits = await Promise.all(cases.map((token) => Effect.runPromiseExit(verifier(token))));
    for (const exit of exits) {
      expect(inspectOktaFailure(exit)).toEqual({
        isFailure: true,
        hasDies: false,
        code: 'invalid_token',
      });
    }

    expect(() =>
      makeOktaTokenVerifier({
        issuer: OKTA_ISSUER,
        audience: 'api://default',
        localJwks: material.jwks,
      }),
    ).toThrow(TypeError);
  });

  it('honors clockToleranceSeconds for recently expired tokens', async () => {
    const verifier = makeOktaTokenVerifier({
      issuer: OKTA_ISSUER,
      audience: TEST_RESOURCE,
      localJwks: material.jwks,
      clockToleranceSeconds: CLOCK_TOLERANCE_SECONDS,
    });
    const token = await mintOktaToken(material, {
      expiresInSeconds: SLIGHTLY_EXPIRED_OFFSET_SECONDS,
    });
    const principal = await Effect.runPromise(verifier(token));
    expect(principal.subject).toBe(TEST_SUBJECT);
  });

  it('rejects revoked tokens via introspect and logs mcp.auth.introspection_inactive', async () => {
    const warnEvents: Array<{ readonly message: string; readonly fields?: McpAuthLogFields }> = [];
    const logger: McpAuthLogger = {
      warn: (message, fields) => {
        warnEvents.push(fields === undefined ? { message } : { message, fields });
      },
    };
    const verifier = makeOktaTokenVerifier({
      issuer: OKTA_ISSUER,
      audience: TEST_RESOURCE,
      localJwks: material.jwks,
      introspect: () => Effect.succeed(false),
      logger,
    });
    const token = await mintOktaToken(material, { jti: 'AT.revoked_1' });
    const exit = await Effect.runPromiseExit(verifier(token));
    expect(Exit.isFailure(exit)).toBe(true);
    expect(warnEvents).toEqual([
      {
        message: 'mcp.auth.introspection_inactive',
        fields: {
          resource: TEST_RESOURCE,
          subject: TEST_SUBJECT,
          clientId: OKTA_CLIENT_ID,
          jti: 'AT.revoked_1',
        },
      },
    ]);
  });

  it('derives ${issuer}/v1/keys by default and integrates with makeMcpAuthMiddleware', async () => {
    const requestedUrls: Array<string> = [];
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation((input: string | URL | Request) => {
        const href = resolveFetchUrl(input);
        requestedUrls.push(href);
        if (href === `${OKTA_ISSUER}/v1/keys`) {
          return Promise.resolve(Response.json(material.jwks));
        }

        return Promise.resolve(new Response('Not Found', { status: HTTP_NOT_FOUND }));
      });
    const authMiddleware = makeMcpAuthMiddleware({
      resource: TEST_RESOURCE,
      authorizationServer: OKTA_ISSUER,
      requiredScopes: ['notes:read'],
      toolkits: [
        Toolkit.make(
          Tool.make('whoami'),
          Tool.make('create_note').annotate(McpAuth.Scopes, ['notes:write']),
        ),
      ],
      verifier: makeOktaTokenVerifier({
        issuer: `${OKTA_ISSUER}/`,
        audience: TEST_RESOURCE,
      }),
    });
    const route = HttpRouter.add(
      'POST',
      '/mcp',
      Effect.gen(function* () {
        const principal = Option.getOrThrow(yield* McpOptionalPrincipal);
        return HttpServerResponse.jsonUnsafe({
          subject: principal.subject,
          clientId: principal.clientId,
          scopes: [...principal.scopes],
        });
      }),
    ).pipe(Layer.provide(authMiddleware.layer));
    const web = HttpRouter.toWebHandler(route.pipe(Layer.provide(HttpServer.layerServices)), {
      disableLogger: true,
    });
    try {
      const readToken = await mintOktaToken(material, { scp: ['notes:read'] });
      const allowedResponse = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${readToken}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'whoami', arguments: {} },
          }),
        }),
      );
      expect(allowedResponse.status).toBe(HTTP_OK);
      expect(await allowedResponse.json()).toEqual({
        subject: TEST_SUBJECT,
        clientId: OKTA_CLIENT_ID,
        scopes: ['notes:read'],
      });
      expect(requestedUrls).toEqual([`${OKTA_ISSUER}/v1/keys`]);

      const deniedResponse = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${readToken}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: { name: 'create_note', arguments: { title: 'Hello' } },
          }),
        }),
      );
      expect(deniedResponse.status).toBe(HTTP_FORBIDDEN);
      expect(deniedResponse.headers.get('www-authenticate')).toContain(
        'error="insufficient_scope"',
      );
      expect(deniedResponse.headers.get('www-authenticate')).toContain(
        'scope="notes:read notes:write"',
      );
    } finally {
      fetchSpy.mockRestore();
      await web.dispose();
    }
  });

  it('uses an explicit jwksUri when provided', async () => {
    const customJwksUri = 'https://keys.okta.test/custom/jwks';
    const requestedUrls: Array<string> = [];
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation((input: string | URL | Request) => {
        const href = resolveFetchUrl(input);
        requestedUrls.push(href);
        if (href === customJwksUri) {
          return Promise.resolve(Response.json(material.jwks));
        }

        return Promise.resolve(new Response('Not Found', { status: HTTP_NOT_FOUND }));
      });
    const verifier = makeOktaTokenVerifier({
      issuer: OKTA_ISSUER,
      audience: TEST_RESOURCE,
      jwksUri: customJwksUri,
    });
    try {
      const token = await mintOktaToken(material, { scp: ['notes:read'] });
      const principal = await Effect.runPromise(verifier(token));
      expect(principal.clientId).toBe(OKTA_CLIENT_ID);
      expect(requestedUrls).toEqual([customJwksUri]);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
