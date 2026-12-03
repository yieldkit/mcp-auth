# Protected Resource Metadata (RFC 9728)

MCP OAuth 2.1 clients discover which authorization server protects an MCP server by reading the `resource_metadata` URL in a `401` `WWW-Authenticate` header and fetching that JSON document.

## Mounting the metadata routes

Pass the same config object you give `McpAuth.layerHttp` as `auth` to `protectedResourceMetadataRoutes` and merge it with your MCP routes:

```ts
import { protectedResourceMetadataRoutes } from '@yieldkit/mcp-auth';

const metadataRoutes = protectedResourceMetadataRoutes({
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['notes:read'],
  toolkits: [NotesToolkit],
  resourceName: 'Notes MCP',
  resourceDocumentation: 'https://docs.example.com/mcp',
});
```

`scopes_supported` is worked out from `requiredScopes`, every `McpAuth.Scopes` annotation in `toolkits`, the scopes of `McpAuth.toolkit` entries, and `additionalScopesSupported` (for scopes such as `offline_access` that no tool requires). Sharing the config object keeps the advertised scopes equal to the enforced ones.

`protectedResourceMetadataRoutes` registers `GET` and `OPTIONS` handlers on:

- `/.well-known/oauth-protected-resource` (unless `{ includeRootAlias: false }` is passed for a non-root resource when mounting multiple MCP endpoints on one router)
- `/.well-known/oauth-protected-resource<pathname>` whenever `resource` has a non-root path (for example `/.well-known/oauth-protected-resource/mcp`)

With `dpop` on the config, the document also lists `dpop_signing_alg_values_supported` and `dpop_bound_access_tokens_required` (RFC 9449 §5.1).

Responses include `Access-Control-Allow-Origin: *` and `Cache-Control: public, max-age=300`.

## URI canonicalization

`canonicalizeResourceUri` requires an `http:` or `https:` URL, lowercases scheme and host, removes default ports (`:443` / `:80`), strips trailing slashes from the pathname, and preserves query strings. Both `buildProtectedResourceMetadata` and `makeJwtTokenVerifier` canonicalize `resource` / `audience` the same way so metadata and token `aud` claims never drift.

## Formatting `WWW-Authenticate` challenges

For custom HTTP routes, you can build standards-compliant responses directly:

- `protectedResourceMetadataUrl(resourceUri)` computes the canonical RFC 9728 metadata URL.
- `formatBearerChallenge(options)` formats a `Bearer ...` header value, sanitizing non-ASCII and control characters to printable US-ASCII (`%x20-7E`) and escaping quotes and backslashes.
- `unauthorizedResponse(options)` returns a `401` JSON response with `WWW-Authenticate` and `Cache-Control: no-store`.
- `insufficientScopeResponse(options)` returns a `403` JSON response with `WWW-Authenticate` and `Cache-Control: no-store`.
