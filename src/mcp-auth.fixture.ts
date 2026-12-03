import type { CryptoKey, JSONWebKeySet } from 'jose';

import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';
import { HttpRouter, HttpServer } from 'effect/http';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

import type { McpAuthLogger } from './logger.ts';

import { mcpAuthCorsMiddleware } from './cors.ts';
import { makeMcpAuthMiddleware } from './http-middleware.ts';
import { McpPrincipal } from './mcp-principal.ts';
import { protectedResourceMetadataRoutes } from './protected-resource.ts';
import { makeJwtTokenVerifier } from './token-verifier.ts';

/**
 * Authorization server issuer URL used across tests.
 */
export const TEST_ISSUER = 'https://idp.example.test';

/**
 * Canonical MCP resource server URI used across tests.
 */
export const TEST_RESOURCE = 'https://mcp.example.test/mcp';

/**
 * Expected RFC 9728 Protected Resource Metadata URL derived from `TEST_RESOURCE`.
 */
export const TEST_METADATA_URL =
  'https://mcp.example.test/.well-known/oauth-protected-resource/mcp';

/**
 * Key identifier (`kid`) attached to ephemeral RS256 test signing keys.
 */
export const TEST_KEY_ID = 'mcp-auth-test-rs256';

/**
 * Test user subject (`sub`) minted into valid access tokens.
 */
export const TEST_SUBJECT = 'usr_alice_42';

/**
 * Test OAuth 2.1 client identifier (`client_id`) minted into valid access tokens.
 */
export const TEST_CLIENT_ID = 'mcp-inspector-client';

/**
 * Default token lifetime in seconds for valid JWT fixtures.
 */
const VALID_TOKEN_TTL_SECONDS = 300;

/**
 * Milliseconds per second for Unix epoch conversion in JWT fixtures.
 */
const MS_PER_SECOND = 1000;

/**
 * Structured response returned by the test `whoami` MCP tool.
 */
export const WhoAmIResult = Schema.Struct({
  /**
   * Authenticated user subject read from `McpPrincipal`.
   */
  subject: Schema.String,

  /**
   * Authenticated OAuth client ID read from `McpPrincipal`.
   */
  clientId: Schema.String,

  /**
   * Granted scopes read from `McpPrincipal`.
   */
  scopes: Schema.Array(Schema.String),
});

/**
 * Structured response returned by the test `create_note` MCP tool.
 */
export const CreateNoteResult = Schema.Struct({
  /**
   * Title of the created note.
   */
  title: Schema.String,

  /**
   * Subject who created the note.
   */
  author: Schema.String,
});

/**
 * JSON-RPC envelope schema wrapping `WhoAmIResult` in MCP `structuredContent`.
 */
export const WhoAmIRpcResponse = Schema.Struct({
  result: Schema.Struct({
    structuredContent: WhoAmIResult,
  }),
});

/**
 * JSON-RPC envelope schema wrapping `CreateNoteResult` in MCP `structuredContent`.
 */
export const CreateNoteRpcResponse = Schema.Struct({
  result: Schema.Struct({
    structuredContent: CreateNoteResult,
  }),
});

/**
 * Test MCP tool reading the request-scoped `McpPrincipal` service.
 */
const WhoAmITool = Tool.make('whoami', {
  description: 'Returns the authenticated OAuth 2.1 principal.',
  success: WhoAmIResult,
  dependencies: [McpPrincipal],
});

/**
 * Test MCP tool requiring the `notes:write` scope via `toolScopes`.
 */
const CreateNoteTool = Tool.make('create_note', {
  description: 'Creates a note owned by the authenticated principal.',
  parameters: Schema.Struct({
    title: Schema.String,
  }),
  success: CreateNoteResult,
  dependencies: [McpPrincipal],
});

/**
 * Toolkit registered on the test `McpServer.layerHttp` endpoint.
 */
const NotesToolkit = Toolkit.make(WhoAmITool, CreateNoteTool);

/**
 * Ephemeral RS256 signing material generated once per test suite.
 */
export type TestSigningMaterial = {
  /**
   * Private key used to sign test JWTs.
   */
  readonly privateKey: CryptoKey;

  /**
   * Public JWKS passed to `makeJwtTokenVerifier({ localJwks })`.
   */
  readonly jwks: JSONWebKeySet;
};

/**
 * Options for minting an RS256 JWT fixture in tests.
 */
export type MintTokenOptions = {
  /**
   * JWT `typ` header value (defaults to `'at+jwt'`).
   */
  readonly typ?: string | undefined;

  /**
   * JWT `iss` claim (defaults to `TEST_ISSUER`).
   */
  readonly issuer?: string | undefined;

  /**
   * JWT `aud` claim (defaults to `TEST_RESOURCE`).
   */
  readonly audience?: string | ReadonlyArray<string> | undefined;

  /**
   * JWT `sub` claim (defaults to `TEST_SUBJECT`).
   */
  readonly subject?: string | undefined;

  /**
   * JWT `client_id` claim (defaults to `TEST_CLIENT_ID`).
   */
  readonly clientId?: string | undefined;

  /**
   * Space-separated `scope` claim (defaults to `'notes:read'`).
   */
  readonly scope?: string | undefined;

  /**
   * Optional `jti` claim.
   */
  readonly jti?: string | undefined;

  /**
   * Relative expiration offset in seconds from now (defaults to `VALID_TOKEN_TTL_SECONDS`).
   */
  readonly expiresInSeconds?: number | undefined;
};

/**
 * Generates an ephemeral RS256 keypair and JWKS for offline JWT tests.
 */
export const createSigningMaterial = async (): Promise<TestSigningMaterial> => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  return {
    privateKey,
    jwks: {
      keys: [{ ...publicJwk, kid: TEST_KEY_ID, use: 'sig', alg: 'RS256' }],
    },
  };
};

/**
 * Signs an RS256 JWT fixture using `material.privateKey`.
 */
export const mintToken = async (
  material: TestSigningMaterial,
  options: MintTokenOptions = {},
): Promise<string> => {
  const {
    typ = 'at+jwt',
    issuer = TEST_ISSUER,
    audience = TEST_RESOURCE,
    subject = TEST_SUBJECT,
    clientId = TEST_CLIENT_ID,
    scope = 'notes:read',
    jti,
    expiresInSeconds = VALID_TOKEN_TTL_SECONDS,
  } = options;
  const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
  const exp = nowSeconds + expiresInSeconds;
  const builder = new SignJWT({ client_id: clientId, scope })
    .setProtectedHeader({ alg: 'RS256', typ, kid: TEST_KEY_ID })
    .setIssuer(issuer)
    .setAudience(typeof audience === 'string' ? audience : [...audience])
    .setSubject(subject)
    .setIssuedAt(nowSeconds)
    .setExpirationTime(exp);
  if (jti !== undefined) {
    builder.setJti(jti);
  }

  return builder.sign(material.privateKey);
};

/**
 * Options for building an in-process test MCP Web handler.
 */
export type CreateTestMcpHandlerOptions = {
  /**
   * Signing material whose public JWKS validates incoming tokens.
   */
  readonly material: TestSigningMaterial;

  /**
   * Optional introspection hook passed to `makeJwtTokenVerifier`.
   */
  readonly introspect?: ((token: string) => Effect.Effect<boolean>) | undefined;

  /**
   * Base required scopes (defaults to `['notes:read']`).
   */
  readonly requiredScopes?: ReadonlyArray<string> | undefined;

  /**
   * Whether to attach `mcpAuthCorsMiddleware()`.
   */
  readonly withCors?: boolean | undefined;

  /**
   * Optional browser origins permitted by both `mcpAuthCorsMiddleware` and `McpServer.layerHttp`.
   */
  readonly allowedOrigins?: ReadonlyArray<string> | undefined;

  /**
   * Resource URI override (defaults to `TEST_RESOURCE`).
   */
  readonly resource?: string | undefined;

  /**
   * Per-tool scope map override (defaults to `{ create_note: ['notes:write'] }`).
   */
  readonly toolScopes?: Readonly<Record<string, ReadonlyArray<string>>> | undefined;

  /**
   * Optional explicit `McpAuthLogger` passed to both verifier and middleware.
   */
  readonly logger?: McpAuthLogger | undefined;

  /**
   * Optional extra `Layer` merged into the Web handler environment (for example
   * `makeMcpAuthLoggerLayer(...)` or a test Effect logger layer).
   */
  readonly extraLayer?: Layer.Layer<never> | undefined;

  /**
   * Whether to pass `disableLogger: true` to `HttpRouter.toWebHandler` (defaults to `true`).
   */
  readonly disableLogger?: boolean | undefined;
};

/**
 * Builds an in-process Web handler combining RFC 9728 metadata routes, optional CORS middleware,
 * OAuth 2.1 auth middleware, and a real Effect 4 `McpServer.layerHttp` endpoint.
 */
export const createTestMcpHandler = (options: CreateTestMcpHandlerOptions) => {
  const resource = options.resource ?? TEST_RESOURCE;
  const verifier = makeJwtTokenVerifier({
    issuer: TEST_ISSUER,
    audience: resource,
    localJwks: options.material.jwks,
    introspect: options.introspect,
    logger: options.logger,
  });
  const authConfig = {
    resource,
    resourceName: 'Notes MCP',
    resourceDocumentation: 'https://docs.example.test/mcp',
    authorizationServer: TEST_ISSUER,
    scopesSupported: ['notes:read', 'notes:write'],
    requiredScopes: options.requiredScopes ?? ['notes:read'],
    toolScopes: options.toolScopes ?? {
      create_note: ['notes:write'],
    },
    verifier,
    logger: options.logger,
  };
  const authMiddleware = makeMcpAuthMiddleware(authConfig);
  const combinedMiddleware =
    options.withCors === true
      ? authMiddleware.combine(
          mcpAuthCorsMiddleware(
            options.allowedOrigins === undefined
              ? undefined
              : { allowedOrigins: options.allowedOrigins },
          ),
        ).layer
      : authMiddleware.layer;
  const registrations = McpServer.toolkit(NotesToolkit).pipe(
    Layer.provide(
      NotesToolkit.toLayer({
        whoami: () =>
          Effect.gen(function* () {
            const principal = yield* McpPrincipal;
            return {
              subject: principal.subject,
              clientId: principal.clientId,
              scopes: [...principal.scopes],
            };
          }),
        create_note: ({ title }) =>
          Effect.gen(function* () {
            const principal = yield* McpPrincipal;
            return {
              title,
              author: principal.subject,
            };
          }),
      }),
    ),
  );
  const baseMcpOptions = {
    name: 'notes-mcp',
    version: '1.0.0',
    path: '/mcp',
    protocols: [McpProtocol.v2026_07_28, McpProtocol.v2025_11_25],
    registrations,
  } as const;
  const mcpServerLayer =
    options.allowedOrigins === undefined
      ? McpServer.layerHttp(baseMcpOptions)
      : McpServer.layerHttp({
          ...baseMcpOptions,
          allowedOrigins: options.allowedOrigins,
        });
  const mcpRoutes = mcpServerLayer.pipe(Layer.provide(combinedMiddleware));
  const metadataRoutes = protectedResourceMetadataRoutes(authConfig);
  const baseLayer = Layer.mergeAll(metadataRoutes, mcpRoutes).pipe(
    Layer.provide(HttpServer.layerServices),
  );
  const appLayer =
    options.extraLayer === undefined ? baseLayer : Layer.mergeAll(baseLayer, options.extraLayer);
  return HttpRouter.toWebHandler(appLayer, { disableLogger: options.disableLogger ?? true });
};

/**
 * Builds a stateless `2026-07-28` MCP JSON-RPC `tools/call` Web `Request`.
 */
export const makeToolCallRequest = (options: {
  readonly toolName: string;
  readonly arguments?: { readonly title: string } | undefined;
  readonly token?: string | undefined;
  readonly mcpNameHeader?: string | undefined;
  readonly origin?: string | undefined;
  readonly url?: string | undefined;
}): Request => {
  const headers = new Headers({
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': McpProtocol.v2026_07_28.protocolVersion,
    'mcp-method': 'tools/call',
    'mcp-name': options.mcpNameHeader ?? options.toolName,
  });
  if (options.token !== undefined) {
    headers.set('authorization', `Bearer ${options.token}`);
  }

  if (options.origin !== undefined) {
    headers.set('origin', options.origin);
  }

  return new Request(options.url ?? TEST_RESOURCE, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: options.toolName,
        arguments: options.arguments ?? {},
        _meta: {
          'io.modelcontextprotocol/protocolVersion': McpProtocol.v2026_07_28.protocolVersion,
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    }),
  });
};
