import { Effect, Layer, Schema } from 'effect';
import { McpProtocol } from 'effect/ai';
import { HttpRouter, HttpServer, HttpServerResponse } from 'effect/http';
import { beforeAll, describe, expect, it } from 'vite-plus/test';

import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import { mcpAuthCorsMiddleware } from './cors.ts';
import { makeMcpAuthMiddleware } from './http-middleware.ts';
import { noopMcpAuthLogger } from './logger.ts';
import {
  CreateNoteRpcResponse,
  createSigningMaterial,
  createTestMcpHandler,
  makeToolCallRequest,
  mintToken,
  TEST_CLIENT_ID,
  TEST_ISSUER,
  TEST_METADATA_URL,
  TEST_RESOURCE,
  TEST_SUBJECT,
  WhoAmIRpcResponse,
} from './mcp-auth.fixture.ts';
import { ProtectedResourceMetadata } from './protected-resource.ts';
import { McpTokenVerificationError } from './token-verifier.ts';

const HTTP_OK = 200;
const HTTP_NO_CONTENT = 204;
const HTTP_BAD_REQUEST = 400;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const EXPIRED_TOKEN_OFFSET_SECONDS = -60;

let material: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
});

describe('OAuth 2.1 MCP HTTP middleware and McpServer integration', () => {
  it('rejects missing Bearer token with 401 and resource_metadata challenge', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const response = await web.handler(makeToolCallRequest({ toolName: 'whoami' }));
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
      expect(response.headers.get('www-authenticate')).toBe(
        `Bearer resource_metadata="${TEST_METADATA_URL}"`,
      );
    } finally {
      await web.dispose();
    }
  });

  it('rejects wrong audience, array aud, wrong typ, or expired tokens with 401 invalid_token', async () => {
    const web = createTestMcpHandler({ material, logger: noopMcpAuthLogger });
    try {
      const badTokens = await Promise.all([
        mintToken(material, { audience: 'https://other.example.test/mcp' }),
        mintToken(material, { audience: [TEST_RESOURCE] }),
        mintToken(material, { audience: [TEST_RESOURCE, 'https://other.example.test/mcp'] }),
        mintToken(material, { typ: 'JWT' }),
        mintToken(material, { expiresInSeconds: EXPIRED_TOKEN_OFFSET_SECONDS }),
      ]);
      const responses = await Promise.all(
        badTokens.map((token) => web.handler(makeToolCallRequest({ toolName: 'whoami', token }))),
      );
      for (const response of responses) {
        expect(response.status).toBe(HTTP_UNAUTHORIZED);
        expect(response.headers.get('www-authenticate')).toContain('error="invalid_token"');
        expect(response.headers.get('www-authenticate')).toContain(
          `resource_metadata="${TEST_METADATA_URL}"`,
        );
      }
    } finally {
      await web.dispose();
    }
  });

  it('provides McpPrincipal to McpServer.layerHttp tools for valid at+jwt tokens', async () => {
    const web = createTestMcpHandler({ material, resource: 'https://mcp.example.test/mcp/' });
    try {
      const token = await mintToken(material, { scope: 'notes:read', jti: 'jti_valid_1' });
      const response = await web.handler(
        makeToolCallRequest({ toolName: 'whoami', mcpNameHeader: 'whoami', token }),
      );
      expect(response.status).toBe(HTTP_OK);
      const rpcResponse = Schema.decodeUnknownSync(WhoAmIRpcResponse)(await response.json());
      expect(rpcResponse.result.structuredContent).toEqual({
        subject: TEST_SUBJECT,
        clientId: TEST_CLIENT_ID,
        scopes: ['notes:read'],
      });

      const prmResponse = await web.handler(new Request(TEST_METADATA_URL, { method: 'GET' }));
      expect(prmResponse.status).toBe(HTTP_OK);
      const prm = Schema.decodeUnknownSync(ProtectedResourceMetadata)(await prmResponse.json());
      expect(prm.resource).toBe(TEST_RESOURCE);
    } finally {
      await web.dispose();
    }
  });

  it('enforces per-tool Mcp-Name scopes with 403 insufficient_scope challenge', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const readOnlyToken = await mintToken(material, { scope: 'notes:read' });
      const forbiddenResponse = await web.handler(
        makeToolCallRequest({
          toolName: 'create_note',
          arguments: { title: 'Hello' },
          mcpNameHeader: 'create_note',
          token: readOnlyToken,
        }),
      );
      expect(forbiddenResponse.status).toBe(HTTP_FORBIDDEN);
      const expectedInsufficientScope = [
        'Bearer error="insufficient_scope"',
        'scope="notes:read notes:write"',
        `resource_metadata="${TEST_METADATA_URL}"`,
      ].join(', ');
      expect(forbiddenResponse.headers.get('www-authenticate')).toBe(expectedInsufficientScope);

      const readWriteToken = await mintToken(material, { scope: 'notes:read notes:write' });
      const okResponse = await web.handler(
        makeToolCallRequest({
          toolName: 'create_note',
          arguments: { title: 'Hello' },
          mcpNameHeader: 'create_note',
          token: readWriteToken,
        }),
      );
      expect(okResponse.status).toBe(HTTP_OK);
      const rpcResponse = Schema.decodeUnknownSync(CreateNoteRpcResponse)(await okResponse.json());
      expect(rpcResponse.result.structuredContent).toEqual({
        title: 'Hello',
        author: TEST_SUBJECT,
      });
    } finally {
      await web.dispose();
    }
  });

  it('enforces toolScopes on legacy 2025-11-25 requests, batches, and rejects spoofed Mcp-Name', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const readOnlyToken = await mintToken(material, { scope: 'notes:read' });
      const readWriteToken = await mintToken(material, { scope: 'notes:read notes:write' });
      const initResponse = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            'mcp-protocol-version': McpProtocol.v2025_11_25.protocolVersion,
            authorization: `Bearer ${readOnlyToken}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
              protocolVersion: McpProtocol.v2025_11_25.protocolVersion,
              capabilities: {},
              clientInfo: { name: 'legacy-client', version: '1.0.0' },
            },
          }),
        }),
      );
      expect(initResponse.status).toBe(HTTP_OK);
      const sessionId = initResponse.headers.get('mcp-session-id') ?? '';
      expect(sessionId.length).toBeGreaterThan(0);

      const legacyForbidden = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            'mcp-protocol-version': McpProtocol.v2025_11_25.protocolVersion,
            'mcp-session-id': sessionId,
            authorization: `Bearer ${readOnlyToken}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: { name: 'create_note', arguments: { title: 'Legacy Note' } },
          }),
        }),
      );
      expect(legacyForbidden.status).toBe(HTTP_FORBIDDEN);

      const legacyAllowed = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            'mcp-protocol-version': McpProtocol.v2025_11_25.protocolVersion,
            'mcp-session-id': sessionId,
            authorization: `Bearer ${readWriteToken}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: { name: 'create_note', arguments: { title: 'Legacy Note' } },
          }),
        }),
      );
      expect(legacyAllowed.status).toBe(HTTP_OK);

      const spoofedHeader = await web.handler(
        makeToolCallRequest({
          toolName: 'create_note',
          arguments: { title: 'Spoofed' },
          mcpNameHeader: 'whoami',
          token: readOnlyToken,
        }),
      );
      expect(spoofedHeader.status).toBe(HTTP_BAD_REQUEST);

      const batchForbidden = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${readOnlyToken}`,
          },
          body: JSON.stringify([
            { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'whoami' } },
            {
              jsonrpc: '2.0',
              id: 5,
              method: 'tools/call',
              params: { name: 'create_note', arguments: { title: 'Batch' } },
            },
          ]),
        }),
      );
      expect(batchForbidden.status).toBe(HTTP_FORBIDDEN);
    } finally {
      await web.dispose();
    }
  });

  it('ignores Object.prototype keys like toString, constructor, and valueOf in Mcp-Name', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const responses = await Promise.all(
        ['toString', 'constructor', 'valueOf'].map((prototypeKey) =>
          web.handler(
            new Request(TEST_RESOURCE, {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                accept: 'application/json, text/event-stream',
                'mcp-protocol-version': McpProtocol.v2026_07_28.protocolVersion,
                'mcp-method': 'tools/list',
                'mcp-name': prototypeKey,
                authorization: `Bearer ${token}`,
              },
              body: JSON.stringify({
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/list',
                params: {
                  _meta: {
                    'io.modelcontextprotocol/protocolVersion':
                      McpProtocol.v2026_07_28.protocolVersion,
                    'io.modelcontextprotocol/clientCapabilities': {},
                  },
                },
              }),
            }),
          ),
        ),
      );
      for (const response of responses) {
        expect(response.status).toBe(HTTP_OK);
      }
    } finally {
      await web.dispose();
    }
  });

  it('rejects tokens when optional introspect hook returns false', async () => {
    let isActive = false;
    const web = createTestMcpHandler({
      material,
      introspect: () => Effect.sync(() => isActive),
    });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const revokedResponse = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(revokedResponse.status).toBe(HTTP_UNAUTHORIZED);
      expect(revokedResponse.headers.get('www-authenticate')).toContain('error="invalid_token"');

      isActive = true;
      const activeResponse = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(activeResponse.status).toBe(HTTP_OK);
    } finally {
      await web.dispose();
    }
  });

  it('exposes WWW-Authenticate and Mcp-Method via CORS middleware, enforces allowlists, and preserves Vary', async () => {
    const allowedOrigin = 'https://inspector.example.test';
    const disallowedOrigin = 'https://evil.example.test';
    const web = createTestMcpHandler({
      material,
      withCors: true,
      allowedOrigins: [allowedOrigin],
    });
    try {
      const preflight = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'OPTIONS',
          headers: { origin: allowedOrigin },
        }),
      );
      expect(preflight.status).toBe(HTTP_NO_CONTENT);
      expect(preflight.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
      expect(preflight.headers.get('vary')).toBe('Origin');
      expect(preflight.headers.get('access-control-allow-headers')).toContain('Mcp-Method');
      expect(preflight.headers.get('access-control-allow-headers')).toContain('Mcp-Name');
      expect(preflight.headers.get('access-control-expose-headers')).toContain('WWW-Authenticate');

      const disallowedPreflight = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'OPTIONS',
          headers: { origin: disallowedOrigin },
        }),
      );
      expect(disallowedPreflight.status).not.toBe(HTTP_NO_CONTENT);
      expect(disallowedPreflight.headers.get('access-control-allow-origin')).toBeNull();
      expect(disallowedPreflight.headers.get('vary')).toBe('Origin');

      const unauthorized = await web.handler(
        makeToolCallRequest({ toolName: 'whoami', origin: allowedOrigin }),
      );
      expect(unauthorized.status).toBe(HTTP_UNAUTHORIZED);
      expect(unauthorized.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
      expect(unauthorized.headers.get('access-control-expose-headers')).toContain(
        'WWW-Authenticate',
      );

      const token = await mintToken(material, { scope: 'notes:read' });
      const authorizedBrowserPost = await web.handler(
        makeToolCallRequest({ toolName: 'whoami', token, origin: allowedOrigin }),
      );
      expect(authorizedBrowserPost.status).toBe(HTTP_OK);
      expect(authorizedBrowserPost.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
      expect(authorizedBrowserPost.headers.get('vary')).toBe('Origin');
    } finally {
      await web.dispose();
    }

    const corsLayer = mcpAuthCorsMiddleware({
      allowedOrigins: [allowedOrigin],
    }).layer;
    const varyRoutes = Layer.mergeAll(
      HttpRouter.add(
        'GET',
        '/vary-existing',
        HttpServerResponse.text('ok').pipe(HttpServerResponse.setHeader('vary', 'Accept-Encoding')),
      ),
      HttpRouter.add(
        'GET',
        '/vary-dedupe',
        HttpServerResponse.text('ok').pipe(
          HttpServerResponse.setHeader('vary', 'Accept-Encoding, origin'),
        ),
      ),
    ).pipe(Layer.provide(corsLayer));
    const varyWeb = HttpRouter.toWebHandler(
      varyRoutes.pipe(Layer.provide(HttpServer.layerServices)),
      { disableLogger: true },
    );
    try {
      const appended = await varyWeb.handler(
        new Request('https://mcp.example.test/vary-existing', {
          method: 'GET',
          headers: { origin: allowedOrigin },
        }),
      );
      expect(appended.status).toBe(HTTP_OK);
      expect(appended.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
      expect(appended.headers.get('vary')).toBe('Accept-Encoding, Origin');

      const noOrigin = await varyWeb.handler(
        new Request('https://mcp.example.test/vary-existing', { method: 'GET' }),
      );
      expect(noOrigin.status).toBe(HTTP_OK);
      expect(noOrigin.headers.get('access-control-allow-origin')).toBeNull();
      expect(noOrigin.headers.get('vary')).toBe('Accept-Encoding, Origin');

      const disallowed = await varyWeb.handler(
        new Request('https://mcp.example.test/vary-existing', {
          method: 'GET',
          headers: { origin: disallowedOrigin },
        }),
      );
      expect(disallowed.status).toBe(HTTP_OK);
      expect(disallowed.headers.get('access-control-allow-origin')).toBeNull();
      expect(disallowed.headers.get('vary')).toBe('Accept-Encoding, Origin');

      const deduped = await varyWeb.handler(
        new Request('https://mcp.example.test/vary-dedupe', {
          method: 'GET',
          headers: { origin: allowedOrigin },
        }),
      );
      expect(deduped.status).toBe(HTTP_OK);
      expect(deduped.headers.get('vary')).toBe('Accept-Encoding, origin');
    } finally {
      await varyWeb.dispose();
    }
  });

  it('rejects spoofed Mcp-Name on legacy 2025-11-25 POST even when toolScopes is empty', async () => {
    const web = createTestMcpHandler({ material, toolScopes: {} });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const initResponse = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
              protocolVersion: McpProtocol.v2025_11_25.protocolVersion,
              capabilities: {},
              clientInfo: { name: 'test-client', version: '1.0.0' },
            },
          }),
        }),
      );
      const sessionId = initResponse.headers.get('mcp-session-id');
      expect(sessionId).toBeTruthy();

      const spoofed = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            authorization: `Bearer ${token}`,
            'mcp-session-id': sessionId ?? '',
            'mcp-name': 'whoami',
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: { name: 'create_note', arguments: { title: 'Spoofed' } },
          }),
        }),
      );
      expect(spoofed.status).toBe(HTTP_BAD_REQUEST);
    } finally {
      await web.dispose();
    }
  });

  it('rejects malformed multi-word Bearer credentials before calling the verifier', async () => {
    let verifierCalls = 0;
    const warnEvents: Array<string> = [];
    const authMiddleware = makeMcpAuthMiddleware({
      resource: TEST_RESOURCE,
      authorizationServer: TEST_ISSUER,
      scopesSupported: ['notes:read'],
      verifier: () => {
        verifierCalls += 1;
        return Effect.fail(
          new McpTokenVerificationError({ code: 'invalid_token', reason: 'rejected' }),
        );
      },
      logger: {
        warn: (message) => {
          warnEvents.push(message);
        },
      },
    });
    const web = HttpRouter.toWebHandler(
      HttpRouter.add('POST', '/mcp', HttpServerResponse.text('ok')).pipe(
        Layer.provide(authMiddleware.layer),
        Layer.provide(HttpServer.layerServices),
      ),
      { disableLogger: true },
    );
    try {
      const response = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: { authorization: 'Bearer one two' },
        }),
      );
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
      expect(verifierCalls).toBe(0);
      expect(warnEvents).toEqual(['mcp.auth.malformed_header']);
    } finally {
      await web.dispose();
    }
  });
});
