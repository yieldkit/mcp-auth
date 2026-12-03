# @yieldkit/mcp-auth

[![npm](https://img.shields.io/npm/v/@yieldkit/mcp-auth)](https://www.npmjs.com/package/@yieldkit/mcp-auth)
[![CI](https://github.com/yieldkit/mcp-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/yieldkit/mcp-auth/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/@yieldkit/mcp-auth)](LICENSE)

OAuth 2.1 authentication, RFC 9728 Protected Resource Metadata, and per-operation scope enforcement for Effect `McpServer.layerHttp` servers.

Validates RFC 9068 `at+jwt` access tokens with strict single-resource `aud` binding, answers missing or insufficient credentials with RFC 9728 `WWW-Authenticate` challenges, provides `McpPrincipal` to MCP tools, and accepts your own logger instance.

## Install

```bash
pnpm add @yieldkit/mcp-auth effect
```

`effect` 4.1.7 or a later 4.1 patch is a peer dependency. The middleware builds on Effect's unstable `HttpRouter` and `McpServer` modules, so a new Effect minor version needs a release of this package. Runs on Node 22.19+, 24.11+ or 26+, and on Bun.

## Quick start

```ts
import {
  McpPrincipal,
  makeMcpAuthMiddleware,
  mcpAuthCorsMiddleware,
  protectedResourceMetadataRoutes,
} from '@yieldkit/mcp-auth';
import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';

const authConfig = {
  resource: 'https://mcp.example.com/mcp',
  resourceName: 'Notes MCP',
  authorizationServer: 'https://auth.example.com',
  scopesSupported: ['notes:read', 'notes:write'],
  requiredScopes: ['notes:read'],
  toolScopes: { create_note: ['notes:write'] },
};

const WhoAmI = Tool.make('whoami', {
  description: 'Returns the authenticated OAuth 2.1 subject.',
  success: Schema.Struct({ subject: Schema.String }),
  dependencies: [McpPrincipal],
});

const NotesToolkit = Toolkit.make(WhoAmI);

const registrations = McpServer.toolkit(NotesToolkit).pipe(
  Layer.provide(
    NotesToolkit.toLayer({
      whoami: () =>
        Effect.gen(function* () {
          const principal = yield* McpPrincipal;
          return { subject: principal.subject };
        }),
    }),
  ),
);

const allowedOrigins = ['https://inspector.example.com'];

const authMiddleware = makeMcpAuthMiddleware(authConfig).combine(
  mcpAuthCorsMiddleware({ allowedOrigins }),
).layer;

export const McpAppRoutes = Layer.mergeAll(
  protectedResourceMetadataRoutes(authConfig),
  McpServer.layerHttp({
    name: 'notes-mcp',
    version: '1.0.0',
    path: '/mcp',
    allowedOrigins,
    protocols: [McpProtocol.v2026_07_28, McpProtocol.v2025_11_25],
    registrations,
  }).pipe(Layer.provide(authMiddleware)),
);
```

Requests without a Bearer token receive `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`. Calls to `create_note` without `notes:write` receive `403 Forbidden` with `error="insufficient_scope"` and the combined step-up scope list.

## Bring your own logger

By default, auth events go through Effect's ambient logger (`Effect.logWithLevel` and `Effect.annotateLogs`), so apps using `@yieldkit/logger` or Effect's built-in logger get structured logs automatically.

To pass your own logger instance directly (sync or returning `Effect.Effect<void>`):

```ts
import { makeMcpAuthMiddleware, type McpAuthLogger } from '@yieldkit/mcp-auth';

const myLogger: McpAuthLogger = {
  debug: (message, fields) => console.debug(message, fields),
  warn: (message, fields) => console.warn(message, fields),
};

const auth = makeMcpAuthMiddleware({
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  scopesSupported: ['notes:read'],
  logger: myLogger,
});
```

You can also inject a logger across your app with `makeMcpAuthLoggerLayer(myLogger)`, wrap a dedicated Effect `Logger.Logger` instance with `fromEffectLogger(effectLogger)`, or pass `noopMcpAuthLogger` to disable auth logs. Raw Bearer tokens and URL query strings are never logged, and errors thrown by a custom logger are caught so they never break authentication. See [Logging](docs/logging.md).

## Common tasks

### Check revocation via introspection

Pass an `introspect` hook to reject revoked access tokens before their `exp` elapses:

```ts
import { makeMcpAuthMiddleware } from '@yieldkit/mcp-auth';
import { Effect } from 'effect';

const auth = makeMcpAuthMiddleware({
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  scopesSupported: ['notes:read'],
  introspect: (token) => checkTokenActive(token),
});
```

### Verify tokens offline in tests

Pass `localJwks` to `makeJwtTokenVerifier` so tests never hit a remote JWKS endpoint:

```ts
import { makeJwtTokenVerifier, makeMcpAuthMiddleware } from '@yieldkit/mcp-auth';

const verifier = makeJwtTokenVerifier({
  issuer: 'https://auth.example.test',
  audience: 'https://mcp.example.test/mcp',
  localJwks: testJwks,
});

const auth = makeMcpAuthMiddleware({
  resource: 'https://mcp.example.test/mcp',
  authorizationServer: 'https://auth.example.test',
  scopesSupported: ['notes:read'],
  verifier,
});
```

## Documentation

| Page                                                               | Covers                                                                           |
| ------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| [Middleware, scopes and CORS](docs/middleware.md)                  | `makeMcpAuthMiddleware`, `McpPrincipal`, `toolScopes`, `mcpAuthCorsMiddleware`   |
| [Token verification](docs/token-verification.md)                   | `makeJwtTokenVerifier`, `makeOktaTokenVerifier`, RFC 9068 checks, `introspect`   |
| [Protected Resource Metadata](docs/protected-resource-metadata.md) | `protectedResourceMetadataRoutes`, `canonicalizeResourceUri`, `WWW-Authenticate` |
| [Logging](docs/logging.md)                                         | `McpAuthLogger`, `fromEffectLogger`, `makeMcpAuthLoggerLayer`, event catalog     |
| [Securing with Auth0](docs/auth0.md)                               | Auth for MCP tenant and API setup, CIMD/DCR, RBAC, On-Behalf-Of, Auth0 pitfalls  |
| [Securing with Okta](docs/okta.md)                                 | Okta Custom Authorization Server setup and built-in `makeOktaTokenVerifier`      |

## Development

```bash
pnpm install
pnpm check   # format, lint and types
pnpm test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)
