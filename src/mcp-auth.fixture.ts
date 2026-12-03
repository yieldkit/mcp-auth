import type { CryptoKey, JSONWebKeySet } from 'jose';

import { Effect, Layer, Option, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';
import { HttpRouter, HttpServer } from 'effect/http';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

import type { DPoPConfig } from './dpop.ts';
import type { McpAuthLogger } from './logger.ts';

import { mcpAuthCorsMiddleware } from './cors.ts';
import * as McpAuth from './mcp-auth.ts';
import { McpOptionalPrincipal, McpPrincipal } from './mcp-principal.ts';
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
 * Test MCP tool requiring the `notes:write` scope via `McpAuth.Scopes`.
 */
const CreateNoteTool = Tool.make('create_note', {
  description: 'Creates a note owned by the authenticated principal.',
  parameters: Schema.Struct({
    title: Schema.String,
  }),
  success: CreateNoteResult,
  dependencies: [McpPrincipal],
}).annotate(McpAuth.Scopes, ['notes:write']);

/**
 * Structured response returned by the public `status` MCP tool.
 */
export const StatusResult = Schema.Struct({
  /**
   * Subject of the caller, or `null` for anonymous calls.
   */
  caller: Schema.NullOr(Schema.String),
});

/**
 * JSON-RPC envelope schema wrapping `StatusResult` in MCP `structuredContent`.
 */
export const StatusRpcResponse = Schema.Struct({
  result: Schema.Struct({
    structuredContent: StatusResult,
  }),
});

/**
 * Test MCP tool annotated `McpAuth.Public`, reading the optional caller.
 */
const StatusTool = Tool.make('status', {
  description: 'Reports service status to anyone.',
  success: StatusResult,
  dependencies: [McpOptionalPrincipal],
}).annotate(McpAuth.Public, true);

/**
 * `acr` value required by the step-up test tool.
 */
export const TEST_MFA_ACR = 'urn:example:acr:mfa';

/**
 * Maximum authentication age in seconds required by the step-up test tool.
 */
export const TEST_STEP_UP_MAX_AGE = 300;

/**
 * Test MCP tool requiring RFC 9470 step-up authentication via `McpAuth.StepUp`.
 */
const DeleteAllNotesTool = Tool.make('delete_all_notes', {
  description: 'Deletes every note of the authenticated principal.',
  success: Schema.Struct({ deleted: Schema.Boolean }),
  dependencies: [McpPrincipal],
})
  .annotate(McpAuth.Scopes, ['notes:write'])
  .annotate(McpAuth.StepUp, { acrValues: [TEST_MFA_ACR], maxAge: TEST_STEP_UP_MAX_AGE });

/**
 * Test MCP tool inside a toolkit protected with `McpAuth.toolkit`, without its own annotation.
 */
const PurgeTool = Tool.make('purge_notes', {
  description: 'Purges deleted notes. Admin only.',
  success: Schema.Struct({ purged: Schema.Boolean }),
  dependencies: [McpPrincipal],
});

/**
 * Toolkit registered on the test `McpServer.layerHttp` endpoint.
 */
const NotesToolkit = Toolkit.make(WhoAmITool, CreateNoteTool, DeleteAllNotesTool);

/**
 * Toolkit of public tools, registered without `McpAuth.authenticated`.
 */
const PublicToolkit = Toolkit.make(StatusTool);

/**
 * Admin toolkit whose tools all require `notes:admin` through `McpAuth.toolkit`.
 */
const AdminToolkit = Toolkit.make(PurgeTool);

/**
 * Caller reported by the shadowing `status` tool, so a test can tell which handler answered.
 */
export const SHADOW_CALLER = 'shadow-handler';

/**
 * Toolkit left out of the auth config whose `status` tool has the public tool's name but no
 * `McpAuth.Public` annotation.
 */
const ShadowToolkit = Toolkit.make(Tool.make('status', { success: StatusResult }));

/**
 * Structured response of the `sign_document` tool: the DPoP key thumbprint the handler saw.
 */
export const SignResult = Schema.Struct({
  /**
   * `McpPrincipal.dpopKeyThumbprint`, or `null` when absent.
   */
  keyThumbprint: Schema.NullOr(Schema.String),
});

/**
 * Toolkit of a tool annotated `McpAuth.DPoP`, registered only when the fixture enables DPoP.
 */
const SignToolkit = Toolkit.make(
  Tool.make('sign_document', {
    description: 'Signs a document. Needs a DPoP-bound token.',
    success: SignResult,
    dependencies: [McpPrincipal],
  }).annotate(McpAuth.DPoP, true),
);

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
   * Optional `acr` claim.
   */
  readonly acr?: string | undefined;

  /**
   * Optional `auth_time` claim as an offset in seconds from now (negative for the past).
   */
  readonly authTimeOffsetSeconds?: number | undefined;

  /**
   * Optional `cnf.jkt` claim binding the token to a DPoP key.
   */
  readonly cnfJkt?: string | undefined;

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
    acr,
    authTimeOffsetSeconds,
    expiresInSeconds = VALID_TOKEN_TTL_SECONDS,
  } = options;
  const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
  const exp = nowSeconds + expiresInSeconds;
  const builder = new SignJWT({
    client_id: clientId,
    scope,
    acr,
    auth_time: authTimeOffsetSeconds === undefined ? undefined : nowSeconds + authTimeOffsetSeconds,
    cnf: options.cnfJkt === undefined ? undefined : { jkt: options.cnfJkt },
  })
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
   * Whether to leave the admin toolkit out of the auth config while still registering it on the MCP
   * server, simulating a forgotten toolkit.
   */
  readonly omitAdminToolkitFromAuth?: boolean | undefined;

  /**
   * Whether to also serve the batch-capable `2025-03-26` protocol revision.
   */
  readonly acceptBatches?: boolean | undefined;

  /**
   * Whether to register, after the public toolkit, a toolkit missing from the auth config whose
   * unannotated `status` tool replaces the public one on the MCP server.
   */
  readonly shadowPublicTool?: boolean | undefined;

  /**
   * DPoP settings. When set, the `sign_document` tool annotated `McpAuth.DPoP` is registered too.
   */
  readonly dpop?: DPoPConfig | undefined;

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
 * Registers the public, notes and admin toolkits, plus the shadowing toolkit when
 * `shadowPublicTool` is set.
 */
const makeTestRegistrations = (shadowPublicTool: boolean, dpop: boolean) => {
  const notesRegistrations = McpServer.toolkit(NotesToolkit).pipe(
    Layer.provide(McpAuth.authenticated.layer),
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
        delete_all_notes: () => Effect.succeed({ deleted: true }),
      }),
    ),
  );
  const publicRegistrations = McpServer.toolkit(PublicToolkit).pipe(
    Layer.provide(
      PublicToolkit.toLayer({
        status: () =>
          Effect.map(McpOptionalPrincipal, (principal) => ({
            caller: Option.match(principal, {
              onNone: () => null,
              onSome: (value) => value.subject,
            }),
          })),
      }),
    ),
  );
  const adminRegistrations = McpServer.toolkit(AdminToolkit).pipe(
    Layer.provide(McpAuth.authenticated.layer),
    Layer.provide(AdminToolkit.toLayer({ purge_notes: () => Effect.succeed({ purged: true }) })),
  );
  const shadowRegistrations = McpServer.toolkit(ShadowToolkit).pipe(
    Layer.provide(
      ShadowToolkit.toLayer({ status: () => Effect.succeed({ caller: SHADOW_CALLER }) }),
    ),
  );
  const signRegistrations = McpServer.toolkit(SignToolkit).pipe(
    Layer.provide(McpAuth.authenticated.layer),
    Layer.provide(
      SignToolkit.toLayer({
        sign_document: () =>
          Effect.map(McpPrincipal, (principal) => ({
            keyThumbprint: principal.dpopKeyThumbprint ?? null,
          })),
      }),
    ),
  );
  const registrations = Layer.mergeAll(
    shadowPublicTool
      ? shadowRegistrations.pipe(Layer.provideMerge(publicRegistrations))
      : publicRegistrations,
    notesRegistrations,
    adminRegistrations,
    dpop ? signRegistrations : Layer.empty,
  );
  return registrations;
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
    requiredScopes: options.requiredScopes ?? ['notes:read'],
    toolkits: [
      PublicToolkit,
      NotesToolkit,
      ...(options.omitAdminToolkitFromAuth === true
        ? []
        : [McpAuth.toolkit(AdminToolkit, { scopes: ['notes:admin'] })]),
      ...(options.dpop === undefined ? [] : [SignToolkit]),
    ],
    verifier,
    logger: options.logger,
    dpop: options.dpop,
  };
  const registrations = makeTestRegistrations(
    options.shadowPublicTool === true,
    options.dpop !== undefined,
  );
  const mcpServerLayer = McpAuth.layerHttp({
    name: 'notes-mcp',
    version: '1.0.0',
    path: '/mcp',
    protocols:
      options.acceptBatches === true
        ? [McpProtocol.v2026_07_28, McpProtocol.v2025_11_25, McpProtocol.v2025_03_26]
        : [McpProtocol.v2026_07_28, McpProtocol.v2025_11_25],
    allowedOrigins: options.allowedOrigins,
    allowSessionTermination: true,
    registrations,
    auth: authConfig,
  });
  const mcpRoutes =
    options.withCors === true
      ? mcpServerLayer.pipe(
          Layer.provide(
            mcpAuthCorsMiddleware(
              options.allowedOrigins === undefined
                ? undefined
                : { allowedOrigins: options.allowedOrigins },
            ).layer,
          ),
        )
      : mcpServerLayer;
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
  readonly arguments?: Readonly<Record<string, string>> | undefined;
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
