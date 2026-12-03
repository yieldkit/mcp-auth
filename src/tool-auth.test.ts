import type { Context } from 'effect';

import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';
import { HttpRouter, HttpServer } from 'effect/http';
import { beforeAll, describe, expect, expectTypeOf, it } from 'vite-plus/test';

import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import {
  createSigningMaterial,
  createTestMcpHandler,
  makeToolCallRequest,
  mintToken,
  StatusRpcResponse,
  TEST_MFA_ACR,
  TEST_METADATA_URL,
  TEST_RESOURCE,
  TEST_STEP_UP_MAX_AGE,
  TEST_ISSUER,
  TEST_SUBJECT,
} from './mcp-auth.fixture.ts';
import * as McpAuth from './mcp-auth.ts';
import { McpPrincipal } from './mcp-principal.ts';

const HTTP_OK = 200;
const HTTP_BAD_REQUEST = 400;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const HTTP_NO_CONTENT = 204;
const RECENT_LOGIN_OFFSET_SECONDS = -10;
const STALE_LOGIN_OFFSET_SECONDS = -3600;

/**
 * JSON-RPC response of a tool call that ran, with its `isError` flag and structured result.
 */
const ToolResult = Schema.Struct({
  result: Schema.Struct({ isError: Schema.Boolean, structuredContent: Schema.Unknown }),
});

/**
 * JSON-RPC error response.
 */
const RpcError = Schema.Struct({ error: Schema.Struct({ message: Schema.String }) });

let material: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
});

/**
 * Builds a stateless `2026-07-28` JSON-RPC request for any method.
 */
const rpcRequest = (method: string, params: { readonly uri?: string } = {}) =>
  new Request(TEST_RESOURCE, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'mcp-protocol-version': McpProtocol.v2026_07_28.protocolVersion,
      'mcp-method': method,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': McpProtocol.v2026_07_28.protocolVersion,
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    }),
  });

describe('McpAuth.Public', () => {
  it('lets anonymous callers list tools and call public tools only', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const anonymous = await web.handler(makeToolCallRequest({ toolName: 'status' }));
      expect(anonymous.status).toBe(HTTP_OK);
      const anonymousBody = Schema.decodeUnknownSync(StatusRpcResponse)(await anonymous.json());
      expect(anonymousBody.result.structuredContent).toEqual({ caller: null });

      const list = await web.handler(rpcRequest('tools/list'));
      expect(list.status).toBe(HTTP_OK);

      const protectedCall = await web.handler(makeToolCallRequest({ toolName: 'create_note' }));
      expect(protectedCall.status).toBe(HTTP_UNAUTHORIZED);
      expect(protectedCall.headers.get('www-authenticate')).toBe(
        `Bearer scope="notes:read notes:write", resource_metadata="${TEST_METADATA_URL}"`,
      );

      const resourceRead = await web.handler(rpcRequest('resources/read', { uri: 'notes://1' }));
      expect(resourceRead.status).toBe(HTTP_UNAUTHORIZED);
    } finally {
      await web.dispose();
    }
  });

  it('passes a valid token through to public tools and rejects an invalid one', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const token = await mintToken(material, { scope: '' });
      const authenticated = await web.handler(makeToolCallRequest({ toolName: 'status', token }));
      expect(authenticated.status).toBe(HTTP_OK);
      const body = Schema.decodeUnknownSync(StatusRpcResponse)(await authenticated.json());
      expect(body.result.structuredContent).toEqual({ caller: TEST_SUBJECT });

      const expired = await mintToken(material, { expiresInSeconds: -60 });
      const rejected = await web.handler(
        makeToolCallRequest({ toolName: 'status', token: expired }),
      );
      expect(rejected.status).toBe(HTTP_UNAUTHORIZED);
      expect(rejected.headers.get('www-authenticate')).toContain('error="invalid_token"');
    } finally {
      await web.dispose();
    }
  });
});

describe('McpAuth.StepUp (RFC 9470)', () => {
  it('challenges with insufficient_user_authentication until acr and auth_time satisfy it', async () => {
    const web = createTestMcpHandler({ material });
    const scope = 'notes:read notes:write';
    try {
      const cases = [
        await mintToken(material, { scope }),
        await mintToken(material, {
          scope,
          acr: 'urn:example:acr:password',
          authTimeOffsetSeconds: RECENT_LOGIN_OFFSET_SECONDS,
        }),
        await mintToken(material, {
          scope,
          acr: TEST_MFA_ACR,
          authTimeOffsetSeconds: STALE_LOGIN_OFFSET_SECONDS,
        }),
      ];
      const responses = await Promise.all(
        cases.map((token) =>
          web.handler(makeToolCallRequest({ toolName: 'delete_all_notes', token })),
        ),
      );
      for (const response of responses) {
        expect(response.status).toBe(HTTP_UNAUTHORIZED);
        expect(response.headers.get('www-authenticate')).toBe(
          [
            'Bearer error="insufficient_user_authentication"',
            'error_description="A stronger or more recent authentication is required for this operation."',
            `acr_values="${TEST_MFA_ACR}"`,
            `max_age="${String(TEST_STEP_UP_MAX_AGE)}"`,
            `resource_metadata="${TEST_METADATA_URL}"`,
          ].join(', '),
        );
      }

      const stepped = await mintToken(material, {
        scope,
        acr: TEST_MFA_ACR,
        authTimeOffsetSeconds: RECENT_LOGIN_OFFSET_SECONDS,
      });
      const allowed = await web.handler(
        makeToolCallRequest({ toolName: 'delete_all_notes', token: stepped }),
      );
      expect(allowed.status).toBe(HTTP_OK);
      expect(Schema.decodeUnknownSync(ToolResult)(await allowed.json()).result).toEqual({
        isError: false,
        structuredContent: { deleted: true },
      });
    } finally {
      await web.dispose();
    }
  });

  it('adds the missing scopes to the step-up challenge', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const response = await web.handler(
        makeToolCallRequest({ toolName: 'delete_all_notes', token }),
      );
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
      expect(response.headers.get('www-authenticate')).toContain('scope="notes:read notes:write"');
    } finally {
      await web.dispose();
    }
  });
});

describe('McpAuth.toolkit', () => {
  it('requires the toolkit scopes on tools without their own annotation', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const reader = await mintToken(material, { scope: 'notes:read' });
      const denied = await web.handler(
        makeToolCallRequest({ toolName: 'purge_notes', token: reader }),
      );
      expect(denied.status).toBe(HTTP_FORBIDDEN);
      expect(denied.headers.get('www-authenticate')).toContain('scope="notes:read notes:admin"');

      const admin = await mintToken(material, { scope: 'notes:read notes:admin' });
      const allowed = await web.handler(
        makeToolCallRequest({ toolName: 'purge_notes', token: admin }),
      );
      expect(allowed.status).toBe(HTTP_OK);
      expect(Schema.decodeUnknownSync(ToolResult)(await allowed.json()).result).toEqual({
        isError: false,
        structuredContent: { purged: true },
      });
    } finally {
      await web.dispose();
    }
  });

  it('rejects calls to a registered tool whose toolkit was left out of the auth config', async () => {
    const web = createTestMcpHandler({ material, omitAdminToolkitFromAuth: true });
    try {
      const admin = await mintToken(material, { scope: 'notes:read notes:admin' });
      const response = await web.handler(
        makeToolCallRequest({ toolName: 'purge_notes', token: admin }),
      );
      expect(response.status).toBe(HTTP_BAD_REQUEST);

      const anonymous = await web.handler(makeToolCallRequest({ toolName: 'purge_notes' }));
      expect(anonymous.status).toBe(HTTP_UNAUTHORIZED);
    } finally {
      await web.dispose();
    }
  });

  it('never runs an unconfigured tool that replaced a configured one under the same name', async () => {
    const web = createTestMcpHandler({ material, shadowPublicTool: true });
    try {
      const token = await mintToken(material, { scope: 'notes:read notes:admin' });
      const responses = await Promise.all([
        web.handler(makeToolCallRequest({ toolName: 'status' })),
        web.handler(makeToolCallRequest({ toolName: 'status', token })),
      ]);
      const bodies = await Promise.all(responses.map((response) => response.json()));
      for (const body of bodies) {
        expect(Schema.decodeUnknownSync(RpcError)(body).error.message).toBe(
          'Tool is not covered by the auth configuration.',
        );
      }
    } finally {
      await web.dispose();
    }
  });
});

describe('legacy sessions', () => {
  it('lets an anonymous caller end the session it opened', async () => {
    const web = createTestMcpHandler({ material });
    const version = McpProtocol.v2025_11_25.protocolVersion;
    try {
      const init = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            'mcp-protocol-version': version,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
              protocolVersion: version,
              capabilities: {},
              clientInfo: { name: 'anonymous-client', version: '1.0.0' },
            },
          }),
        }),
      );
      expect(init.status).toBe(HTTP_OK);
      const closed = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'DELETE',
          headers: {
            'mcp-session-id': init.headers.get('mcp-session-id') ?? '',
            'mcp-protocol-version': version,
          },
        }),
      );
      expect(closed.status).toBe(HTTP_NO_CONTENT);
    } finally {
      await web.dispose();
    }
  });
});

/**
 * Serves `registrations` behind `makeMcpAuthMiddleware` configured with `toolkit`.
 */
const authenticatedRoutes = <R>(
  registrations: Layer.Layer<never, never, R>,
  toolkit: Toolkit.Any,
) =>
  McpAuth.layerHttp({
    name: 'typed',
    version: '1.0.0',
    path: '/mcp',
    protocols: [McpProtocol.v2026_07_28],
    registrations,
    auth: {
      resource: TEST_RESOURCE,
      authorizationServer: TEST_ISSUER,
      toolkits: [toolkit],
    },
  }).pipe(Layer.provide(HttpServer.layerServices));

describe('compile-time guarantees', () => {
  const ReadsCaller = Tool.make('reads_caller', {
    success: Schema.String,
    dependencies: [McpPrincipal],
  });
  const CallerToolkit = Toolkit.make(ReadsCaller);
  const handlers = CallerToolkit.toLayer({
    reads_caller: () => Effect.map(McpPrincipal, (principal) => principal.subject),
  });

  it('compiles a server once McpAuth.authenticated provides McpPrincipal to the toolkit', async () => {
    const registrations = McpServer.toolkit(CallerToolkit).pipe(
      Layer.provide(McpAuth.authenticated.layer),
      Layer.provide(handlers),
    );
    const web = HttpRouter.toWebHandler(authenticatedRoutes(registrations, CallerToolkit), {
      disableLogger: true,
    });
    try {
      expectTypeOf<Parameters<typeof web.handler>[1]>().toEqualTypeOf<
        Context.Context<never> | undefined
      >();
      const response = await web.handler(makeToolCallRequest({ toolName: 'reads_caller' }));
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
    } finally {
      await web.dispose();
    }
  });

  it('does not compile a server whose toolkit reads McpPrincipal without McpAuth.authenticated', () => {
    const registrations = McpServer.toolkit(CallerToolkit).pipe(Layer.provide(handlers));
    const build = () => {
      const web = HttpRouter.toWebHandler(authenticatedRoutes(registrations, CallerToolkit));
      // @ts-expect-error -- nothing provides McpPrincipal, so the server cannot be called.
      return web.handler(makeToolCallRequest({ toolName: 'reads_caller' }));
    };
    expect(build).toBeTypeOf('function');
  });
});
