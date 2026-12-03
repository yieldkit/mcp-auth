# Middleware, scopes and CORS

`makeMcpAuthMiddleware` wraps an Effect `HttpRouter` route (such as `McpServer.layerHttp`), validates OAuth 2.1 Bearer access tokens, checks base and per-operation scopes, and provides `McpPrincipal` to downstream handlers.

## Options

| Option                  | Required | Description                                                                                                                  |
| ----------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `resource`              | Yes      | Canonical URI of this MCP endpoint (for example `https://mcp.example.com/mcp`). Canonicalized via `canonicalizeResourceUri`. |
| `authorizationServer`   | Yes      | Issuer URL (`iss`) of the OAuth 2.1 Authorization Server.                                                                    |
| `scopesSupported`       | Yes      | Full list of OAuth 2.1 scopes supported by this server (shared with `protectedResourceMetadataRoutes`).                      |
| `requiredScopes`        | No       | Base scopes required on every authenticated MCP request. Defaults to `[]`.                                                   |
| `toolScopes`            | No       | Additional per-tool, per-prompt, or per-resource scopes keyed by operation name or URI.                                      |
| `jwksUri`               | No       | Explicit JWKS endpoint URL. Defaults to `${authorizationServer.replace(/\/+$/, '')}/jwks`.                                   |
| `verifier`              | No       | Custom `McpTokenVerifier` replacing the built-in `makeJwtTokenVerifier`.                                                     |
| `introspect`            | No       | Optional revocation hook `(token: string) => Effect.Effect<boolean>` forwarded to `makeJwtTokenVerifier`.                    |
| `logger`                | No       | Custom `McpAuthLogger` instance for auth events. See [Logging](logging.md).                                                  |
| `resourceName`          | No       | Human-readable display name shared with `protectedResourceMetadataRoutes`.                                                   |
| `resourceDocumentation` | No       | Documentation URL shared with `protectedResourceMetadataRoutes`.                                                             |

## Reading `McpPrincipal` in MCP tools

Declare `McpPrincipal` in a tool's `dependencies` array and yield it in the handler:

```ts
import { McpPrincipal, hasScope } from '@yieldkit/mcp-auth';
import { Effect, Schema } from 'effect';
import { Tool } from 'effect/ai';

const WhoAmI = Tool.make('whoami', {
  description: 'Returns the authenticated caller.',
  success: Schema.Struct({ subject: Schema.String, canWrite: Schema.Boolean }),
  dependencies: [McpPrincipal],
});

const whoamiHandler = () =>
  Effect.gen(function* () {
    const principal = yield* McpPrincipal;
    return {
      subject: principal.subject,
      canWrite: hasScope(principal, 'notes:write'),
    };
  });
```

Helper functions exported for handlers:

- `hasScope(principal, scope)`
- `hasAllScopes(principal, requiredScopes)`
- `missingScopes(principal, requiredScopes)`

## Per-operation scope enforcement

`toolScopes` works across both stateless `2026-07-28` and legacy `2025-11-25` MCP protocol transports:

- On `POST` requests, the middleware inspects Effect's cached JSON body for single requests and JSON-RPC batches:
  - `tools/call` and `prompts/get` map to `params.name`.
  - `resources/read`, `resources/subscribe`, and `resources/unsubscribe` map to `params.uri`.
- When an `Mcp-Name` header is also present, it is decoded with `McpServer.decodeNameHeader` and reconciled against the JSON-RPC body targets. If the header disagrees with any body target, the request is rejected with `400 Bad Request` (`invalid_request`) to block header spoofing.
- `toolScopes` is copied into a `Map` at middleware construction time, so names like `toString`, `constructor`, or `valueOf` never hit `Object.prototype`.
- When any required scope is missing, the middleware replies with `403 Forbidden` and a `WWW-Authenticate` challenge listing the union of scopes the caller already holds plus the newly required scopes, so step-up authorization preserves existing grants.

## CORS for browser MCP clients

Browser-based MCP clients (such as MCP Inspector) cannot read `WWW-Authenticate` or `Mcp-Session-Id` headers unless the server exposes them. Combine `mcpAuthCorsMiddleware` with `makeMcpAuthMiddleware`, and pass the same `allowedOrigins` list to `McpServer.layerHttp` because Effect's MCP HTTP transport enforces its own `Origin` allowlist on every request carrying an `Origin` header:

```ts
import { makeMcpAuthMiddleware, mcpAuthCorsMiddleware } from '@yieldkit/mcp-auth';
import { Layer } from 'effect';
import { McpServer } from 'effect/ai';

const allowedOrigins = ['https://inspector.example.com'];

const authLayer = makeMcpAuthMiddleware(config).combine(
  mcpAuthCorsMiddleware({ allowedOrigins }),
).layer;

const mcpRoutes = McpServer.layerHttp({
  name: 'notes-mcp',
  version: '1.0.0',
  path: '/mcp',
  allowedOrigins,
  registrations,
}).pipe(Layer.provide(authLayer));
```

Defaults when `mcpAuthCorsMiddleware()` is called without options:

- `allowedOrigins`: `['*']` (when explicit origins are given, `Vary: Origin` is appended on every response without overwriting existing `Vary` tokens)
- `allowedMethods`: `GET, POST, DELETE, OPTIONS`
- `allowedHeaders`: `Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name` (if any tool annotates parameters with `x-mcp-header`, include the corresponding `Mcp-Param-<Name>` header names alongside these defaults in `allowedHeaders`)
- `exposedHeaders`: `WWW-Authenticate, Mcp-Session-Id`
