# Middleware and CORS

`McpAuth.layerHttp` takes the options of Effect's `McpServer.layerHttp` plus `auth`, the configuration below. It validates OAuth 2.1 Bearer access tokens, enforces the auth rules annotated on each tool, and provides `McpOptionalPrincipal` to downstream handlers. See [Authorizing tools](authorization.md) for the annotations.

It combines two pieces you can also use on their own:

- `makeMcpAuthMiddleware(config)`, the `HttpRouter` middleware that checks the token against the tool named in the request body. Use it alone to protect plain `HttpRouter` routes.
- `McpAuth.guard(config)`, a global MCP middleware that checks, when a tool runs, that it is the tool whose annotations the HTTP middleware enforced. Effect keeps only the last tool registered under a name, so without the guard a toolkit missing from `toolkits` could replace a configured tool and run under its rule. If you build the endpoint with `McpServer.layerHttp` or `McpServer.layerHttpRequestScoped` yourself, merge `McpAuth.guard(config)` into `registrations` and provide `makeMcpAuthMiddleware(config).layer`.

## Options

| Option                      | Required | Description                                                                                                                  |
| --------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `resource`                  | Yes      | Canonical URI of this MCP endpoint (for example `https://mcp.example.com/mcp`). Canonicalized via `canonicalizeResourceUri`. |
| `authorizationServer`       | Yes      | Issuer URL (`iss`) of the OAuth 2.1 Authorization Server.                                                                    |
| `toolkits`                  | Yes      | Every toolkit registered on the server, plain or wrapped with `McpAuth.toolkit`. Calls to tools outside them are rejected.   |
| `requiredScopes`            | No       | Base scopes required on every request except public tool calls. Defaults to `[]`.                                            |
| `additionalScopesSupported` | No       | Scopes advertised in `scopes_supported` that no tool requires, such as `offline_access`. Never enforced.                     |
| `jwksUri`                   | No       | Explicit JWKS endpoint URL. Defaults to `${authorizationServer.replace(/\/+$/, '')}/jwks`.                                   |
| `verifier`                  | No       | Custom `McpTokenVerifier` replacing the built-in `makeJwtTokenVerifier`.                                                     |
| `introspect`                | No       | Optional revocation hook `(token: string) => Effect.Effect<boolean>` forwarded to `makeJwtTokenVerifier`.                    |
| `logger`                    | No       | Custom `McpAuthLogger` instance for auth events. See [Logging](logging.md).                                                  |
| `resourceName`              | No       | Human-readable display name shared with `protectedResourceMetadataRoutes`.                                                   |
| `resourceDocumentation`     | No       | Documentation URL shared with `protectedResourceMetadataRoutes`.                                                             |
| `dpop`                      | No       | DPoP (RFC 9449) settings: accept sender-constrained tokens, or require them with `required: true`. See [DPoP](dpop.md).      |

Both throw a `TypeError` at startup for an invalid `resource`, contradictory or malformed annotations, invalid scope tokens, tool names registered in more than one toolkit, and the options `toolScopes` and `scopesSupported` of earlier releases.

## Reading the caller in MCP tools

Declare `McpPrincipal` in a tool's `dependencies`, and attach `McpAuth.authenticated` to its toolkit, which provides it:

```ts
import { McpAuth, McpPrincipal, hasScope } from '@yieldkit/mcp-auth';
import { Effect, Layer, Schema } from 'effect';
import { McpServer, Tool, Toolkit } from 'effect/ai';

const WhoAmI = Tool.make('whoami', {
  description: 'Returns the authenticated caller.',
  success: Schema.Struct({ subject: Schema.String, canWrite: Schema.Boolean }),
  dependencies: [McpPrincipal],
});

const NotesToolkit = Toolkit.make(WhoAmI);

const registrations = McpServer.toolkit(NotesToolkit).pipe(
  Layer.provide(McpAuth.authenticated.layer),
  Layer.provide(
    NotesToolkit.toLayer({
      whoami: () =>
        Effect.map(McpPrincipal, (principal) => ({
          subject: principal.subject,
          canWrite: hasScope(principal, 'notes:write'),
        })),
    }),
  ),
);
```

Without `McpAuth.authenticated`, the server doesn't compile, because nothing provides `McpPrincipal`. Tools annotated `McpAuth.Public` read `McpOptionalPrincipal` instead, which holds `Option.none()` for anonymous calls.

Helper functions exported for handlers:

- `hasScope(principal, scope)`
- `hasAllScopes(principal, requiredScopes)`
- `missingScopes(principal, requiredScopes)`

## How tool calls are matched

Tool rules apply across both stateless `2026-07-28` and legacy `2025-11-25` MCP protocol transports:

- On `POST` requests, the middleware reads Effect's cached JSON body for single requests and JSON-RPC batches. `tools/call` maps to `params.name`; `prompts/get` to `params.name`; `resources/read`, `resources/subscribe`, and `resources/unsubscribe` to `params.uri`.
- A batch needs the union of every call's requirements, and is anonymous-allowed only when every message is.
- When an `Mcp-Name` header is also present, it is decoded with `McpServer.decodeNameHeader` and reconciled against the JSON-RPC body targets. If the header disagrees with any body target, the request is rejected with `400 Bad Request` (`invalid_request`) to block header spoofing.
- Tool rules are kept in a `Map` built at startup, so names like `toString`, `constructor`, or `valueOf` never hit `Object.prototype`. A `tools/call` without a string name, or for a tool outside `toolkits`, is rejected with `400 Bad Request` once the caller is authenticated, and with `401` before that.

## CORS for browser MCP clients

Browser-based MCP clients (such as MCP Inspector) cannot read `WWW-Authenticate` or `Mcp-Session-Id` headers unless the server exposes them. Provide `mcpAuthCorsMiddleware` to the MCP routes, and pass the same `allowedOrigins` list to `McpAuth.layerHttp` because Effect's MCP HTTP transport enforces its own `Origin` allowlist on every request carrying an `Origin` header:

```ts
import { McpAuth, mcpAuthCorsMiddleware } from '@yieldkit/mcp-auth';
import { Layer } from 'effect';
import { McpProtocol } from 'effect/ai';

const allowedOrigins = ['https://inspector.example.com'];

const mcpRoutes = McpAuth.layerHttp({
  name: 'notes-mcp',
  version: '1.0.0',
  path: '/mcp',
  protocols: [McpProtocol.v2026_07_28],
  allowedOrigins,
  registrations,
  auth: config,
}).pipe(Layer.provide(mcpAuthCorsMiddleware({ allowedOrigins }).layer));
```

CORS runs outside the auth middleware this way, so `401` and `403` responses carry the CORS headers too.

Defaults when `mcpAuthCorsMiddleware()` is called without options:

- `allowedOrigins`: `['*']` (when explicit origins are given, `Vary: Origin` is appended on every response without overwriting existing `Vary` tokens)
- `allowedMethods`: `GET, POST, DELETE, OPTIONS`
- `allowedHeaders`: `Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, DPoP` (if any tool annotates parameters with `x-mcp-header`, include the corresponding `Mcp-Param-<Name>` header names alongside these defaults in `allowedHeaders`)
- `exposedHeaders`: `WWW-Authenticate, Mcp-Session-Id, DPoP-Nonce`
