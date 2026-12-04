import { Layer, Schema } from 'effect';
import { HttpRouter, HttpServer } from 'effect/http';
import { beforeAll, describe, expect, it } from 'vite-plus/test';

import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import {
  createSigningMaterial,
  createTestMcpHandler,
  TEST_ISSUER,
  TEST_METADATA_URL,
  TEST_RESOURCE,
} from './mcp-auth.fixture.ts';
import {
  buildProtectedResourceMetadata,
  canonicalizeResourceUri,
  ProtectedResourceMetadata,
  protectedResourceMetadataRoutes,
  protectedResourceMetadataUrl,
} from './protected-resource.ts';

const HTTP_OK = 200;
const HTTP_NO_CONTENT = 204;

let material: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
});

describe('Protected Resource Metadata (RFC 9728)', () => {
  it('canonicalizes root-origin, trailing-slash, and default-port resource URIs', () => {
    expect(canonicalizeResourceUri('https://mcp.example.com/')).toBe('https://mcp.example.com');
    expect(canonicalizeResourceUri('https://mcp.example.com/mcp/')).toBe(
      'https://mcp.example.com/mcp',
    );
    expect(canonicalizeResourceUri('HTTPS://MCP.Example.Com:443/mcp/?tenant=blue')).toBe(
      'https://mcp.example.com/mcp?tenant=blue',
    );
    expect(() => canonicalizeResourceUri('api://default')).toThrow(TypeError);
    expect(() => canonicalizeResourceUri('urn:example:mcp')).toThrow(TypeError);
    expect(() => protectedResourceMetadataUrl('api://default')).toThrow(TypeError);
  });

  it('computes canonical path-aware RFC 9728 metadata URLs and preserves query strings', () => {
    expect(protectedResourceMetadataUrl('https://mcp.example.com/mcp')).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource/mcp',
    );
    expect(protectedResourceMetadataUrl('https://mcp.example.com/api/v1/mcp/')).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource/api/v1/mcp',
    );
    expect(protectedResourceMetadataUrl('https://mcp.example.com/')).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource',
    );
    expect(protectedResourceMetadataUrl('https://mcp.example.com')).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource',
    );
    expect(protectedResourceMetadataUrl('https://mcp.example.test/mcp?tenant=blue')).toBe(
      'https://mcp.example.test/.well-known/oauth-protected-resource/mcp?tenant=blue',
    );
    expect(protectedResourceMetadataUrl('https://mcp.example.test/?tenant=blue')).toBe(
      'https://mcp.example.test/.well-known/oauth-protected-resource?tenant=blue',
    );
  });

  it('builds a valid RFC 9728 metadata document and omits empty scopes_supported', () => {
    const doc = buildProtectedResourceMetadata({
      resource: 'https://mcp.example.com/',
      authorizationServer: TEST_ISSUER,
      requiredScopes: ['notes:read', 'notes:write'],
      resourceName: 'Notes MCP',
    });
    expect(Schema.decodeSync(ProtectedResourceMetadata)(doc)).toEqual({
      resource: 'https://mcp.example.com',
      authorization_servers: [TEST_ISSUER],
      scopes_supported: ['notes:read', 'notes:write'],
      bearer_methods_supported: ['header'],
      resource_name: 'Notes MCP',
    });

    const minimal = Schema.decodeSync(ProtectedResourceMetadata)({
      resource: 'https://mcp.example.test',
    });
    expect(minimal).toEqual({ resource: 'https://mcp.example.test' });

    const docWithEmptyScopes = buildProtectedResourceMetadata({
      resource: TEST_RESOURCE,
      authorizationServer: TEST_ISSUER,
      requiredScopes: [],
    });
    expect('scopes_supported' in docWithEmptyScopes).toBe(false);
    expect(Schema.decodeSync(ProtectedResourceMetadata)(docWithEmptyScopes)).toEqual({
      resource: TEST_RESOURCE,
      authorization_servers: [TEST_ISSUER],
      bearer_methods_supported: ['header'],
    });
  });

  it('serves GET and OPTIONS on path-inserted and root metadata routes with CORS', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const pathResponse = await web.handler(new Request(TEST_METADATA_URL, { method: 'GET' }));
      expect(pathResponse.status).toBe(HTTP_OK);
      expect(pathResponse.headers.get('access-control-allow-origin')).toBe('*');
      expect(pathResponse.headers.get('cache-control')).toBe('public, max-age=300');
      const pathBody = await pathResponse.json();
      expect(Schema.decodeUnknownSync(ProtectedResourceMetadata)(pathBody)).toEqual({
        resource: TEST_RESOURCE,
        authorization_servers: [TEST_ISSUER],
        scopes_supported: ['notes:read', 'notes:write', 'notes:admin'],
        bearer_methods_supported: ['header'],
        resource_name: 'Notes MCP',
        resource_documentation: 'https://docs.example.test/mcp',
      });

      const rootResponse = await web.handler(
        new Request('https://mcp.example.test/.well-known/oauth-protected-resource', {
          method: 'GET',
        }),
      );
      expect(rootResponse.status).toBe(HTTP_OK);
      expect(rootResponse.headers.get('access-control-allow-origin')).toBe('*');

      const preflight = await web.handler(new Request(TEST_METADATA_URL, { method: 'OPTIONS' }));
      expect(preflight.status).toBe(HTTP_NO_CONTENT);
      expect(preflight.headers.get('access-control-allow-origin')).toBe('*');
      expect(preflight.headers.get('cache-control')).toBe('public, max-age=300');
    } finally {
      await web.dispose();
    }
  });

  it('serves advertised metadata URLs for percent-encoded, Unicode, and special-char paths', async () => {
    const encodedResources = [
      'https://mcp.example.test/café',
      'https://mcp.example.test/client%20space/mcp',
      'https://mcp.example.test/v1/a*b',
    ];
    const statuses = await Promise.all(
      encodedResources.map(async (resource) => {
        const web = HttpRouter.toWebHandler(
          protectedResourceMetadataRoutes({
            resource,
            authorizationServer: TEST_ISSUER,
            requiredScopes: ['notes:read'],
          }).pipe(Layer.provide(HttpServer.layerServices)),
          { disableLogger: true },
        );
        try {
          const response = await web.handler(new Request(protectedResourceMetadataUrl(resource)));
          return response.status;
        } finally {
          await web.dispose();
        }
      }),
    );
    expect(statuses).toEqual([HTTP_OK, HTTP_OK, HTTP_OK]);
  });

  it('supports mounting multiple non-root metadata routes when includeRootAlias is false', async () => {
    const first = 'https://mcp.example.test/one';
    const second = 'https://mcp.example.test/two';
    const routes = Layer.mergeAll(
      protectedResourceMetadataRoutes({
        resource: first,
        authorizationServer: TEST_ISSUER,
        requiredScopes: ['notes:read'],
      }),
      protectedResourceMetadataRoutes(
        {
          resource: second,
          authorizationServer: TEST_ISSUER,
          requiredScopes: ['notes:write'],
        },
        { includeRootAlias: false },
      ),
    ).pipe(Layer.provide(HttpServer.layerServices));
    const web = HttpRouter.toWebHandler(routes, { disableLogger: true });
    try {
      const firstRes = await web.handler(new Request(protectedResourceMetadataUrl(first)));
      const secondRes = await web.handler(new Request(protectedResourceMetadataUrl(second)));
      expect(firstRes.status).toBe(HTTP_OK);
      expect(secondRes.status).toBe(HTTP_OK);
    } finally {
      await web.dispose();
    }
  });
});
