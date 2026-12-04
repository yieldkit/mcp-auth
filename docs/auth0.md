# Securing an MCP server with Auth0

Auth0 packages its MCP support as [Auth for MCP](https://auth0.com/ai/docs/mcp/overview). Auth0 acts as the authorization server: it signs users in, registers MCP clients, issues access tokens bound to your MCP server, and can exchange those tokens to call your other APIs. `@yieldkit/mcp-auth` covers the resource server side: it publishes RFC 9728 metadata pointing at your Auth0 tenant, sends `WWW-Authenticate` challenges, verifies Auth0 access tokens, and enforces scopes per tool.

Auth0 can issue RFC 9068 (`at+jwt`) access tokens and accepts the RFC 8707 `resource` parameter that MCP clients send. With the tenant and API settings below, the built-in `makeJwtTokenVerifier` verifies Auth0 tokens without a custom verifier.

## Who does what

| Concern                                                                   | Auth0                 | `@yieldkit/mcp-auth`                                  |
| ------------------------------------------------------------------------- | --------------------- | ----------------------------------------------------- |
| Protected Resource Metadata (`/.well-known/oauth-protected-resource`)     | No                    | `protectedResourceMetadataRoutes`                     |
| `401` / `403` with `WWW-Authenticate`                                     | No                    | `McpAuth.layerHttp`                                   |
| Authorization server metadata (`/.well-known/oauth-authorization-server`) | Yes                   | No                                                    |
| User login, MFA, social and enterprise connections                        | Yes (Universal Login) | No                                                    |
| Client registration (manual, CIMD, DCR)                                   | Yes                   | No                                                    |
| Consent and RBAC (which scopes a user may get)                            | Yes                   | No                                                    |
| Access token signature, `typ`, `iss`, `aud`, `exp` checks                 | No                    | `makeJwtTokenVerifier`                                |
| Scope checks per MCP tool, resource, or prompt                            | No                    | `requiredScopes` and `McpAuth.Scopes`                 |
| Calling your own APIs as the user (On-Behalf-Of token exchange)           | Yes                   | Exposes the verified token as `McpPrincipal.rawToken` |
| Third-party API tokens (Token Vault)                                      | Yes                   | No                                                    |

## 1. Configure tenant settings

In the Auth0 Dashboard, go to **Settings -> Advanced** and enable:

- **Resource Parameter Compatibility Profile**. MCP clients send the RFC 8707 `resource` parameter, not Auth0's `audience` parameter. With this profile on, Auth0 uses `resource` as the token audience when `audience` is absent. If a client sends both, `audience` wins.
- **Include Issuer in Authorization Responses**. Auth0 adds `iss` to authorization responses so clients can detect mix-up attacks.

Then turn on the client registration methods you want (see [step 3](#3-register-mcp-clients)).

MCP clients that register through CIMD or DCR are third-party applications in Auth0. Third-party applications can only sign users in with domain-level connections, so promote each connection your users need (database, social, or enterprise):

```bash
auth0 api get connections
auth0 api patch connections/YOUR_CONNECTION_ID --data '{"is_domain_connection": true}'
```

## 2. Create an API for your MCP server

Auth0 represents your MCP server as an API (resource server). Create one in **Applications -> APIs -> Create API**, or with the Auth0 CLI:

```bash
auth0 api post resource-servers --data '{
  "identifier": "https://mcp.example.com/mcp",
  "name": "Notes MCP",
  "signing_alg": "RS256",
  "token_dialect": "rfc9068_profile_authz",
  "enforce_policies": true,
  "scopes": [
    {"value": "notes:read", "description": "Read notes"},
    {"value": "notes:write", "description": "Create and edit notes"}
  ]
}'
```

- **Identifier** must be your canonical MCP resource URI, the same value as `resource` in `McpAuthConfig`, with no trailing slash. See [Trailing slash in the API identifier](#trailing-slash-in-the-api-identifier).
- **Signing algorithm** must be `RS256` so tokens verify against the tenant's public JWKS.
- **`token_dialect`** must be an RFC 9068 dialect: `rfc9068_profile`, or `rfc9068_profile_authz` to also add a `permissions` claim. In the Dashboard this is **Settings -> Access Token Settings -> Access Token Profile -> RFC 9068**. The RFC 9068 profile gives tokens a `typ: "at+jwt"` header, a top-level `client_id` claim (instead of `azp`), and a `jti`.
- **`enforce_policies`** turns on RBAC. Auth0 then puts only the requested scopes that the user's roles allow into the `scope` claim, and `@yieldkit/mcp-auth` enforces scopes from that claim.

Give users access through roles:

```bash
auth0 roles create --name "Notes Editor" --description "Read and write notes"
auth0 roles permissions add YOUR_ROLE_ID --api-id "https://mcp.example.com/mcp" --permissions "notes:read,notes:write"
auth0 users roles assign "USER_ID" --roles "YOUR_ROLE_ID"
```

### Allow third-party clients to call the API

Clients registered through CIMD or DCR are third-party applications. They need a grant for your API before Auth0 will issue them tokens for it. For DCR you can't configure each client one by one, so set a baseline grant in **Applications -> APIs -> your API -> Settings -> Default Permissions for Third-Party Applications**. Authorize **User-Delegated Access** and select the scopes MCP clients may request.

## 3. Register MCP clients

Auth0 supports three ways to register MCP clients. Auth0 recommends CIMD for production.

### Client ID Metadata Document (CIMD)

The client hosts its metadata as JSON at an HTTPS URL, and that URL serves as its client ID. Enable **Settings -> Advanced -> Client ID Metadata Document Registration** (Management API: `client_id_metadata_document_supported`) so Auth0 advertises CIMD support in its authorization server metadata. Then either:

- Register clients you trust one by one: **Applications -> Create Application -> Import from URL**, or `POST /api/v2/clients/cimd/register` with `external_client_id` set to the CIMD URL.
- Let clients register themselves at runtime: enable **CIMD with Dynamic Registration** (`client_id_metadata_document_dynamic_registration_supported`). This feature is in Early Access.

CIMD clients must be native or regular web applications, and they cannot use shared client secrets. Public clients use `token_endpoint_auth_method: "none"` with PKCE. Confidential clients use `private_key_jwt`, which requires an Enterprise plan.

### Dynamic Client Registration (DCR)

Enable **Settings -> Advanced -> Dynamic Client Registration (DCR)**, or run:

```bash
auth0 tenant-settings update set flags.enable_dynamic_client_registration
```

Auth0's DCR endpoint is open: anyone who can reach it can create applications in your tenant without a token. Auth0's mitigations are a Tenant Access Control List or a reverse proxy, and both require an Enterprise plan. To audit registrations, search the tenant logs for `type:sapi AND description:"Dynamic client registration"`.

### Manual registration

Create the application yourself. For example, this registers MCP Inspector (callback `http://localhost:6274/oauth/callback`) as a third-party confidential client:

```bash
auth0 api post clients --data '{
  "name": "MCP Inspector",
  "app_type": "regular_web",
  "is_first_party": false,
  "callbacks": ["http://localhost:6274/oauth/callback"],
  "grant_types": ["authorization_code"],
  "token_endpoint_auth_method": "client_secret_post",
  "oidc_conformant": true,
  "jwt_configuration": { "alg": "RS256" }
}'
```

## 4. Wire `@yieldkit/mcp-auth`

Auth0's issuer (`iss`) ends with a trailing slash (`https://<tenant>.auth0.com/`), and its JWKS endpoint is at `/.well-known/jwks.json` rather than `/jwks`. Pass both explicitly:

```ts
import {
  McpAuth,
  McpPrincipal,
  mcpAuthCorsMiddleware,
  protectedResourceMetadataRoutes,
  type McpAuthConfig,
} from '@yieldkit/mcp-auth';
import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';

const AUTH0_DOMAIN = 'your-tenant.us.auth0.com';
const AUTH0_ISSUER = `https://${AUTH0_DOMAIN}/`;

const WhoAmI = Tool.make('whoami', {
  description: 'Returns the authenticated Auth0 subject and client.',
  success: Schema.Struct({
    subject: Schema.String,
    clientId: Schema.String,
    scopes: Schema.Array(Schema.String),
  }),
  dependencies: [McpPrincipal],
});

const CreateNote = Tool.make('create_note', {
  description: 'Creates a note owned by the caller.',
  parameters: Schema.Struct({ title: Schema.String }),
  success: Schema.Struct({ title: Schema.String, author: Schema.String }),
  dependencies: [McpPrincipal],
}).annotate(McpAuth.Scopes, ['notes:write']);

const NotesToolkit = Toolkit.make(WhoAmI, CreateNote);

const authConfig: McpAuthConfig = {
  resource: 'https://mcp.example.com/mcp',
  resourceName: 'Notes MCP',
  authorizationServer: AUTH0_ISSUER,
  jwksUri: `https://${AUTH0_DOMAIN}/.well-known/jwks.json`,
  requiredScopes: ['notes:read'],
  toolkits: [NotesToolkit],
};

const registrations = McpServer.toolkit(NotesToolkit).pipe(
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
        Effect.map(McpPrincipal, (principal) => ({ title, author: principal.subject })),
    }),
  ),
);

const allowedOrigins = ['https://inspector.example.com'];

export const Auth0McpRoutes = Layer.mergeAll(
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

## How the flow works

1. The MCP client calls `/mcp` without a token and receives:

   ```http
   HTTP/1.1 401 Unauthorized
   WWW-Authenticate: Bearer scope="notes:read", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
   ```

2. The client fetches `/.well-known/oauth-protected-resource/mcp` and finds `authorization_servers: ["https://your-tenant.us.auth0.com/"]`.
3. The client fetches Auth0's `/.well-known/oauth-authorization-server` metadata, then registers through CIMD or DCR or uses a client ID it already has.
4. The client opens Auth0's `/authorize` endpoint with PKCE and `resource=https://mcp.example.com/mcp`. The user signs in through Universal Login and consents to the scopes.
5. The client exchanges the code at Auth0's `/oauth/token` and calls `/mcp` with `Authorization: Bearer <access token>`.
6. `McpAuth.layerHttp` verifies the token, and `McpAuth.authenticated` provides `McpPrincipal` to your tools. A call to `create_note` without `notes:write` receives `403` with `error="insufficient_scope"`.

## Roles and the `permissions` claim

With RBAC on, Auth0 sets the `scope` claim to the requested scopes the user's roles allow. `@yieldkit/mcp-auth` enforces `requiredScopes` and `McpAuth.Scopes` against `scope` only. A user whose roles lack `notes:write` gets a token without it, and calls to `create_note` return `403 insufficient_scope`.

With `rfc9068_profile_authz`, Auth0 also adds a `permissions` array listing everything the user's roles allow, whether or not the client requested it. The middleware doesn't use it, but you can read it in a tool, for example to hide tools the user could never call:

```ts
const principal = yield * McpPrincipal;
const permissions = Array.isArray(principal.claims['permissions'])
  ? principal.claims['permissions'].filter((value): value is string => typeof value === 'string')
  : [];
```

Base access decisions on `principal.scopes`, not `permissions`. The scopes are what the user consented to give this client.

## Calling your own APIs as the user (On-Behalf-Of)

Auth0's On-Behalf-Of token exchange (RFC 8693) lets the MCP server trade the token it received, whose audience is the MCP server, for a token whose audience is a downstream API, keeping the user's identity. In Auth0 this needs:

- An application with `app_type: "resource_server"`, `resource_server_identifier` set to your MCP API identifier, and `token_exchange.allow_any_profile_of_type: ["on_behalf_of_token_exchange"]`.
- A downstream API that grants that application user-delegated access.

The verified bearer token is available as `McpPrincipal.rawToken`. Pass it to Auth0's SDK, for example `@auth0/auth0-api-js`:

```ts
import { ApiClient } from '@auth0/auth0-api-js';

const apiClient = new ApiClient({
  domain: AUTH0_DOMAIN,
  audience: 'https://mcp.example.com/mcp',
  clientId: process.env.MCP_AUTH0_CLIENT_ID!,
  clientSecret: process.env.MCP_AUTH0_CLIENT_SECRET!,
});

// Inside a tool handler:
const principal = yield * McpPrincipal;
const exchanged =
  yield *
  Effect.tryPromise(() =>
    apiClient.getTokenOnBehalfOf(principal.rawToken, {
      audience: 'https://api.example.com/',
      scope: 'read:private',
    }),
  );
// exchanged.accessToken is bound to https://api.example.com/
```

Never forward `principal.rawToken` itself to another API. Its audience is your MCP server, so a correctly configured downstream API rejects it, and forwarding it turns your MCP server into a confused deputy. See Auth0's [Call First-Party APIs on a User's Behalf](https://auth0.com/ai/docs/mcp/get-started/call-your-apis-on-users-behalf) for the full setup.

## Testing with MCP Inspector

```bash
npx @modelcontextprotocol/inspector@latest
```

Set the transport to **Streamable HTTP** and the URL to your `/mcp` endpoint. Either enter the client ID and secret of a manually registered application under **Authentication**, or let Inspector register itself through DCR. After **Connect**, Inspector runs the flow above and lists the tools.

## Auth0 specifics and troubleshooting

### Trailing slash in the API identifier

`@yieldkit/mcp-auth` canonicalizes `resource` by removing trailing slashes, so `https://mcp.example.com/mcp/` and `http://localhost:3001/` become `https://mcp.example.com/mcp` and `http://localhost:3001`. It then requires `aud` to equal that canonical value exactly. Auth0 copies the API identifier into `aud` as written. If the identifier ends in a slash, every token fails with `401 invalid_token` ("Access token audience does not match this MCP resource").

Auth0's own MCP quickstarts use `http://localhost:3001/` as the identifier, so don't copy that value. Create the API with an identifier without the trailing slash, such as `http://localhost:3001/mcp`. Auth0 doesn't let you change an API identifier after creation, so create a new API if the existing one ends in a slash.

### Trailing slash in `authorizationServer`

Auth0 sets `iss` to `https://<domain>/` (with a trailing slash) in its discovery document and its JWTs. Without the trailing slash in `authorizationServer`, `iss` verification fails with `401 invalid_token`. With a custom domain, set `authorizationServer` to `https://<custom-domain>/` and `jwksUri` to `https://<custom-domain>/.well-known/jwks.json`, because tokens issued through the custom domain carry it in `iss`.

### Always set `jwksUri`

Without `jwksUri`, `makeJwtTokenVerifier` defaults to `${authorizationServer}/jwks`. Auth0 publishes its signing keys at `https://<domain>/.well-known/jwks.json`, so `jwksUri` is required.

### Avoid requesting `openid` alongside MCP API scopes

When a client requests `openid` for your API, Auth0 issues `aud` as a two-element array:

```json
["https://mcp.example.com/mcp", "https://your-tenant.us.auth0.com/userinfo"]
```

`makeJwtTokenVerifier` accepts only a single string `aud`, which prevents a token issued for several audiences from being replayed. Keep `scopes_supported` to your MCP API scopes so clients request only those and Auth0 issues a single-audience token. It lists `requiredScopes` and the annotated scopes; add `additionalScopesSupported: ['offline_access']` if clients should get refresh tokens. A client that requests `openid` anyway gets `401 invalid_token`.

### `resource` is ignored when `audience` is also sent

With the Resource Parameter Compatibility Profile on, Auth0 still prefers `audience` over `resource`. A client that sends an `audience` for a different API gets a token for that API, which the verifier rejects. Auth0 also stops forwarding `resource` to upstream identity providers while the profile is on.

### Using Auth0's default (non-RFC 9068) token profile

If an existing API can't switch to an RFC 9068 dialect, Auth0 issues tokens with `typ: "JWT"` and `azp` instead of `typ: "at+jwt"` and `client_id`, and `makeJwtTokenVerifier` rejects them. In that case, pass a custom `verifier` on `McpAuthConfig` that verifies against Auth0's JWKS, maps `azp` to `clientId`, and rejects tokens whose `aud` isn't your canonical resource URI. Switch to RFC 9068 when you can, because the `at+jwt` header stops ID tokens from being accepted as access tokens.

### No tools or `403` after login

The user's roles probably don't include the scopes. With RBAC on, Auth0 silently drops requested scopes the user isn't allowed, so the token is valid but lacks them. Check the user's role assignments and the role permissions on the API. For third-party clients, also check the API's **Default Permissions for Third-Party Applications**.

## References

- [Auth for MCP overview](https://auth0.com/ai/docs/mcp/overview)
- [Authorization for Your MCP Server](https://auth0.com/ai/docs/mcp/get-started/authorization-for-your-mcp-server)
- [Resource Parameter Compatibility Profile](https://auth0.com/ai/docs/mcp/guides/resource-param-compatibility-profile)
- [Register your MCP Client Application](https://auth0.com/ai/docs/mcp/guides/registering-your-mcp-client-application)
- [Register Applications with CIMD](https://auth0.com/docs/get-started/auth0-overview/create-applications/register-applications-with-cimd)
- [Dynamic Client Registration](https://auth0.com/ai/docs/mcp/guides/registering-your-mcp-client-application/dynamic-client-registration)
- [Call First-Party APIs on a User's Behalf](https://auth0.com/ai/docs/mcp/get-started/call-your-apis-on-users-behalf)
- [Test your MCP Server with MCP Inspector](https://auth0.com/ai/docs/mcp/guides/test-your-mcp-server-with-mcp-inspector)
- [Token dialect options](https://auth0.com/docs/get-started/apis/enable-role-based-access-control-for-apis#token-dialect-options)
