# @yieldkit/mcp-auth

[![npm](https://img.shields.io/npm/v/@yieldkit/mcp-auth)](https://www.npmjs.com/package/@yieldkit/mcp-auth)
[![CI](https://github.com/yieldkit/mcp-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/yieldkit/mcp-auth/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/@yieldkit/mcp-auth)](LICENSE)

OAuth 2.1 authentication, RFC 9728 Protected Resource Metadata, and per-tool authorization for Effect `McpServer.layerHttp` servers.

Validates RFC 9068 `at+jwt` access tokens with strict single-resource `aud` binding, and answers missing or insufficient credentials with RFC 9728 `WWW-Authenticate` challenges. Auth rules are annotations on the tools themselves, so renaming a tool can't detach it from its rule: `McpAuth.Public` for tools anyone may call, `McpAuth.Scopes` for extra scopes, and `McpAuth.StepUp` for RFC 9470 step-up authentication.

## Install

```bash
pnpm add @yieldkit/mcp-auth effect
```

`effect` 4.1.7 or a later 4.1 patch is a peer dependency. The middleware builds on Effect's unstable `HttpRouter` and `McpServer` modules, so a new Effect minor version needs a release of this package. Runs on Node 22.19+, 24.11+ or 26+, and on Bun.

## Quick start

```ts
import {
  McpAuth,
  McpPrincipal,
  mcpAuthCorsMiddleware,
  protectedResourceMetadataRoutes,
} from '@yieldkit/mcp-auth';
import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';

const WhoAmI = Tool.make('whoami', {
  description: 'Returns the authenticated OAuth 2.1 subject.',
  success: Schema.Struct({ subject: Schema.String }),
  dependencies: [McpPrincipal],
});

const CreateNote = Tool.make('create_note', {
  description: 'Creates a note.',
  parameters: Schema.Struct({ title: Schema.String }),
  success: Schema.Struct({ title: Schema.String, author: Schema.String }),
  dependencies: [McpPrincipal],
}).annotate(McpAuth.Scopes, ['notes:write']);

const NotesToolkit = Toolkit.make(WhoAmI, CreateNote);

const authConfig = {
  resource: 'https://mcp.example.com/mcp',
  resourceName: 'Notes MCP',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['notes:read'],
  toolkits: [NotesToolkit],
};

const registrations = McpServer.toolkit(NotesToolkit).pipe(
  Layer.provide(McpAuth.authenticated.layer),
  Layer.provide(
    NotesToolkit.toLayer({
      whoami: () => Effect.map(McpPrincipal, (principal) => ({ subject: principal.subject })),
      create_note: ({ title }) =>
        Effect.map(McpPrincipal, (principal) => ({ title, author: principal.subject })),
    }),
  ),
);

const allowedOrigins = ['https://inspector.example.com'];

export const McpAppRoutes = Layer.mergeAll(
  protectedResourceMetadataRoutes(authConfig),
  McpAuth.layerHttp({
    name: 'notes-mcp',
    version: '1.0.0',
    path: '/mcp',
    allowedOrigins,
    protocols: [McpProtocol.v2026_07_28, McpProtocol.v2025_11_25],
    registrations,
    auth: authConfig,
  }).pipe(Layer.provide(mcpAuthCorsMiddleware({ allowedOrigins }).layer)),
);
```

Requests without a Bearer token receive `401 Unauthorized` with `WWW-Authenticate: Bearer scope="notes:read", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`. Calls to `create_note` without `notes:write` receive `403 Forbidden` with `error="insufficient_scope"` and the combined scope list. The metadata document advertises `notes:read` and `notes:write`, worked out from the config and the annotations.

`McpAuth.layerHttp` is `McpServer.layerHttp` with an `auth` option. It authenticates every request and checks, when a tool runs, that it is the tool whose annotations were enforced. `McpAuth.authenticated` provides `McpPrincipal` to the toolkit's handlers. Leave it out and the server doesn't compile, because nothing else provides `McpPrincipal`. A `tools/call` for a tool that isn't in one of the configured `toolkits` is rejected, so a forgotten toolkit can't skip its checks.

See [Authorizing tools](docs/authorization.md) for public tools, step-up authentication, rules for a whole toolkit, and the list of mistakes caught at compile time and at startup.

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
  toolkits: [NotesToolkit],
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
  toolkits: [NotesToolkit],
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
  toolkits: [NotesToolkit],
  verifier,
});
```

## Documentation

| Page                                                               | Covers                                                                           |
| ------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| [Authorizing tools](docs/authorization.md)                         | `McpAuth.Public`, `McpAuth.Scopes`, `McpAuth.StepUp`, `McpAuth.toolkit`          |
| [DPoP](docs/dpop.md)                                               | Sender-constrained tokens (RFC 9449), `McpAuth.DPoP`, replay cache, nonces       |
| [Middleware and CORS](docs/middleware.md)                          | `McpAuth.layerHttp` options, `McpAuth.authenticated`, `mcpAuthCorsMiddleware`    |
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
