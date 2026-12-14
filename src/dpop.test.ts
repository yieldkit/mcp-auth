import { Effect, Schema } from 'effect';
import { Tool, Toolkit } from 'effect/ai';
import { beforeAll, describe, expect, it } from 'vite-plus/test';

import type { DPoPClientKey } from './dpop.fixture.ts';
import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import { buildAuthPolicy } from './auth-policy.ts';
import { createDPoPClientKey, makeDPoPToolCallRequest, mintDPoPProof } from './dpop.fixture.ts';
import { makeMemoryDPoPReplayCache, resolveDPoPConfig } from './dpop.ts';
import {
  createSigningMaterial,
  createTestMcpHandler,
  makeToolCallRequest,
  mintToken,
  SignResult,
  TEST_ISSUER,
  TEST_METADATA_URL,
  TEST_RESOURCE,
} from './mcp-auth.fixture.ts';
import * as McpAuth from './mcp-auth.ts';
import { buildProtectedResourceMetadata } from './protected-resource.ts';

const HTTP_OK = 200;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const HTTP_SERVICE_UNAVAILABLE = 503;
const STALE_SECONDS = -120;
const ALGS = 'algs="ES256 PS256 RS256 EdDSA"';
const SCOPE = 'notes:read';
const NONCE = 'nonce-1';

/**
 * JSON-RPC response of `sign_document`.
 */
const SignRpcResponse = Schema.Struct({
  result: Schema.Struct({ isError: Schema.Boolean, structuredContent: SignResult }),
});

let material: TestSigningMaterial;
let client: DPoPClientKey;
let otherClient: DPoPClientKey;

beforeAll(async () => {
  [material, client, otherClient] = await Promise.all([
    createSigningMaterial(),
    createDPoPClientKey(),
    createDPoPClientKey(),
  ]);
});

/**
 * Sends a `sign_document` call with a DPoP-bound token and a proof built from `proofOptions`.
 */
const boundToken = (key: DPoPClientKey = client) => mintToken(material, { cnfJkt: key.thumbprint });

describe('DPoP (RFC 9449)', () => {
  it('runs a tool for a DPoP-bound token with a valid proof and exposes the key thumbprint', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const token = await boundToken();
      const proof = await mintDPoPProof(client, { accessToken: token });
      const response = await web.handler(
        makeDPoPToolCallRequest({ toolName: 'sign_document', token, proof }),
      );
      expect(response.status).toBe(HTTP_OK);
      const body = Schema.decodeUnknownSync(SignRpcResponse)(await response.json());
      expect(body.result).toEqual({
        isError: false,
        structuredContent: { keyThumbprint: client.thumbprint },
      });
    } finally {
      await web.dispose();
    }
  });

  it('offers both schemes without a token and keeps accepting unbound Bearer tokens', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const missing = await web.handler(makeToolCallRequest({ toolName: 'whoami' }));
      expect(missing.status).toBe(HTTP_UNAUTHORIZED);
      expect(missing.headers.get('www-authenticate')).toBe(
        `Bearer scope="${SCOPE}", resource_metadata="${TEST_METADATA_URL}", DPoP scope="${SCOPE}", ${ALGS}, resource_metadata="${TEST_METADATA_URL}"`,
      );

      const bearer = await web.handler(
        makeToolCallRequest({ toolName: 'whoami', token: await mintToken(material) }),
      );
      expect(bearer.status).toBe(HTTP_OK);
    } finally {
      await web.dispose();
    }
  });

  it('rejects Bearer use of a bound token, unbound DPoP tokens, and Bearer calls to McpAuth.DPoP tools', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const bound = await boundToken();
      const unbound = await mintToken(material);
      const proof = await mintDPoPProof(client, { accessToken: unbound });
      const responses = await Promise.all([
        web.handler(makeToolCallRequest({ toolName: 'whoami', token: bound })),
        web.handler(
          makeDPoPToolCallRequest({
            toolName: 'whoami',
            token: unbound,
            proof,
          }),
        ),
        web.handler(makeToolCallRequest({ toolName: 'sign_document', token: unbound })),
      ]);
      for (const response of responses) {
        expect(response.status).toBe(HTTP_UNAUTHORIZED);
        expect(response.headers.get('www-authenticate')).toMatch(
          /^DPoP error="invalid_token", error_description="[^"]+", algs="/u,
        );
      }
    } finally {
      await web.dispose();
    }
  });

  it('rejects proofs that fail any RFC 9449 check', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const token = await boundToken();
      const proofs = await Promise.all([
        mintDPoPProof(client, { accessToken: token, method: 'GET' }),
        mintDPoPProof(client, { accessToken: token, uri: 'https://mcp.example.test/other' }),
        mintDPoPProof(client, { accessToken: token, ath: 'wrong' }),
        mintDPoPProof(client, { accessToken: token, iatOffsetSeconds: STALE_SECONDS }),
        mintDPoPProof(client, { accessToken: token, iatOffsetSeconds: -STALE_SECONDS }),
        mintDPoPProof(client, { accessToken: token, typ: 'JWT' }),
        mintDPoPProof(otherClient, { accessToken: token }),
        mintDPoPProof(client, { accessToken: token, uri: 'https://user:pw@mcp.example.test/mcp' }),
        mintDPoPProof(client, { accessToken: token, uri: `${TEST_RESOURCE}?a=1` }),
        mintDPoPProof(client, { accessToken: token, uri: `${TEST_RESOURCE}#f` }),
      ]);
      const responses = await Promise.all([
        web.handler(makeDPoPToolCallRequest({ toolName: 'whoami', token, proof: undefined })),
        ...proofs.map((proof) =>
          web.handler(makeDPoPToolCallRequest({ toolName: 'whoami', token, proof })),
        ),
      ]);
      for (const response of responses) {
        expect(response.status).toBe(HTTP_UNAUTHORIZED);
        expect(response.headers.get('www-authenticate')).toContain(
          'DPoP error="invalid_dpop_proof"',
        );
      }
    } finally {
      await web.dispose();
    }
  });

  it('accepts a proof only once', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const token = await boundToken();
      const proof = await mintDPoPProof(client, { accessToken: token });
      const first = await web.handler(
        makeDPoPToolCallRequest({ toolName: 'whoami', token, proof }),
      );
      const replay = await web.handler(
        makeDPoPToolCallRequest({ toolName: 'whoami', token, proof }),
      );
      expect([first.status, replay.status]).toEqual([HTTP_OK, HTTP_UNAUTHORIZED]);
    } finally {
      await web.dispose();
    }
  });

  it('challenges with the DPoP scheme for missing scopes on a DPoP request', async () => {
    const web = createTestMcpHandler({ material, dpop: {} });
    try {
      const token = await boundToken();
      const response = await web.handler(
        makeDPoPToolCallRequest({
          toolName: 'create_note',
          token,
          proof: await mintDPoPProof(client, { accessToken: token }),
        }),
      );
      expect(response.status).toBe(HTTP_FORBIDDEN);
      expect(response.headers.get('www-authenticate')).toMatch(
        /^DPoP error="insufficient_scope", .*algs=/u,
      );
    } finally {
      await web.dispose();
    }
  });

  it('accepts only DPoP when required', async () => {
    const web = createTestMcpHandler({ material, dpop: { required: true } });
    try {
      const missing = await web.handler(makeToolCallRequest({ toolName: 'whoami' }));
      expect(missing.headers.get('www-authenticate')).toMatch(/^DPoP scope=/u);
      const bearer = await web.handler(
        makeToolCallRequest({ toolName: 'whoami', token: await mintToken(material) }),
      );
      expect(bearer.status).toBe(HTTP_UNAUTHORIZED);
      expect(bearer.headers.get('www-authenticate')).toContain('DPoP error="invalid_token"');
    } finally {
      await web.dispose();
    }
  });

  it('asks for a server nonce and hands out the next one on success', async () => {
    const nonce = {
      current: Effect.succeed(NONCE),
      isValid: (value: string) => Effect.succeed(value === NONCE),
    };
    const web = createTestMcpHandler({ material, dpop: { nonce } });
    try {
      const token = await boundToken();
      const withoutNonce = await web.handler(
        makeDPoPToolCallRequest({
          toolName: 'whoami',
          token,
          proof: await mintDPoPProof(client, { accessToken: token }),
        }),
      );
      expect(withoutNonce.status).toBe(HTTP_UNAUTHORIZED);
      expect(withoutNonce.headers.get('www-authenticate')).toContain('DPoP error="use_dpop_nonce"');
      expect(withoutNonce.headers.get('dpop-nonce')).toBe(NONCE);

      const withNonce = await web.handler(
        makeDPoPToolCallRequest({
          toolName: 'whoami',
          token,
          proof: await mintDPoPProof(client, { accessToken: token, nonce: NONCE }),
        }),
      );
      expect(withNonce.status).toBe(HTTP_OK);
      expect(withNonce.headers.get('dpop-nonce')).toBe(NONCE);
    } finally {
      await web.dispose();
    }
  });

  it('treats the DPoP scheme as malformed when DPoP is off', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const token = await boundToken();
      const response = await web.handler(
        makeDPoPToolCallRequest({
          toolName: 'whoami',
          token,
          proof: await mintDPoPProof(client, { accessToken: token }),
        }),
      );
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
      expect(response.headers.get('www-authenticate')).toMatch(/^Bearer error="invalid_token"/u);
    } finally {
      await web.dispose();
    }
  });

  it('fails closed with 503 when the replay cache is full', async () => {
    const web = createTestMcpHandler({
      material,
      dpop: { replayCache: makeMemoryDPoPReplayCache({ maxEntries: 1 }) },
    });
    try {
      const token = await boundToken();
      const send = async () =>
        web.handler(
          makeDPoPToolCallRequest({
            toolName: 'whoami',
            token,
            proof: await mintDPoPProof(client, { accessToken: token }),
          }),
        );
      const first = await send();
      const second = await send();
      const statuses = [first.status, second.status];
      expect(statuses).toEqual([HTTP_OK, HTTP_SERVICE_UNAVAILABLE]);
    } finally {
      await web.dispose();
    }
  });
});

describe('DPoP configuration', () => {
  const Signed = Tool.make('signed').annotate(McpAuth.DPoP, true);

  it('throws at startup for DPoP rules the config cannot satisfy or that contradict', () => {
    const cases: ReadonlyArray<readonly [string, () => void]> = [
      ['no dpop settings', () => buildAuthPolicy({ toolkits: [Toolkit.make(Signed)] })],
      [
        'no dpop settings',
        () =>
          buildAuthPolicy({
            toolkits: [McpAuth.toolkit(Toolkit.make(Tool.make('a')), { dpop: true })],
          }),
      ],
      [
        'cannot also require',
        () =>
          buildAuthPolicy({
            dpop: {},
            toolkits: [
              Toolkit.make(
                Tool.make('a').annotate(McpAuth.Public, true).annotate(McpAuth.DPoP, true),
              ),
            ],
          }),
      ],
      [
        'must be true',
        () =>
          buildAuthPolicy({
            dpop: {},
            toolkits: [Toolkit.make(Tool.make('a').annotate(McpAuth.DPoP, false))],
          }),
      ],
      // @ts-expect-error -- HS256 is symmetric, so it can't prove possession of a private key.
      ['not an asymmetric', () => resolveDPoPConfig({ algorithms: ['HS256'] })],
      ['non-negative integer', () => resolveDPoPConfig({ proofMaxAgeSeconds: -1 })],
    ];
    for (const [message, build] of cases) {
      expect(build).toThrow(message);
    }
  });

  it('advertises DPoP in the protected resource metadata', () => {
    expect(
      buildProtectedResourceMetadata({
        resource: TEST_RESOURCE,
        authorizationServer: TEST_ISSUER,
        dpop: { required: true, algorithms: ['ES256'] },
      }),
    ).toMatchObject({
      dpop_signing_alg_values_supported: ['ES256'],
      dpop_bound_access_tokens_required: true,
    });
  });
});
