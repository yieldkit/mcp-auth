# Securing an MCP server with Okta

Okta issues verifiable JWT access tokens from **Custom Authorization Servers** (including the built-in `default` server). Because Okta's access tokens use `typ: "JWT"`, `cid` (for the client ID), and `scp` (a JSON string array for scopes) instead of RFC 9068's `typ: "at+jwt"`, `client_id`, and space-delimited `scope`, pass the built-in `makeOktaTokenVerifier` as the `verifier` of your auth config.

## 1. Configure an Okta Custom Authorization Server

Do **not** use the Okta **Org Authorization Server** (`https://<your-okta-domain>`). Access tokens minted by the Org Authorization Server are opaque to third-party resource servers and cannot be validated locally against JWKS.

In the Okta Admin Console (**Security -> API -> Authorization Servers**):

1. **Create a Custom Authorization Server** (recommended over sharing `default` so the `aud` claim is bound exclusively to your MCP server):
   - **Name**: `Notes MCP`
   - **Audience**: Your canonical MCP resource URI without a trailing slash, for example `https://mcp.example.com/mcp`.
   - Note the resulting **Issuer URI**, for example `https://dev-123456.okta.com/oauth2/aus1234567890abcdef`.

2. **Add your MCP scopes**
   Open the **Scopes** tab and add each scope your MCP server enforces (for example `notes:read` and `notes:write`).

3. **Configure an Access Policy**
   Open the **Access Policies** tab, add a policy assigned to the OAuth clients allowed to call your MCP server (or all clients if using dynamic client registration), and add a rule permitting the **Authorization Code** grant (with PKCE) and your MCP scopes.

4. **Note the JWKS URI**
   Okta Custom Authorization Servers publish signing keys at:
   `https://<your-okta-domain>/oauth2/<authServerId>/v1/keys` (`makeOktaTokenVerifier` derives this URL automatically from `issuer`).

## 2. Mount on your Effect `McpServer`

Pass `makeOktaTokenVerifier` as `verifier` on `McpAuthConfig` and publish RFC 9728 metadata pointing at your Okta Custom Authorization Server:

```ts
import {
  McpAuth,
  McpPrincipal,
  makeOktaTokenVerifier,
  mcpAuthCorsMiddleware,
  protectedResourceMetadataRoutes,
  type McpAuthConfig,
} from '@yieldkit/mcp-auth';
import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';

const OKTA_ISSUER = 'https://dev-123456.okta.com/oauth2/aus1234567890abcdef';
const MCP_RESOURCE = 'https://mcp.example.com/mcp';

const WhoAmI = Tool.make('whoami', {
  description: 'Returns the authenticated Okta subject and client.',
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
  resource: MCP_RESOURCE,
  resourceName: 'Notes MCP',
  authorizationServer: OKTA_ISSUER,
  requiredScopes: ['notes:read'],
  toolkits: [NotesToolkit],
  verifier: makeOktaTokenVerifier({
    issuer: OKTA_ISSUER,
    audience: MCP_RESOURCE,
  }),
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

export const OktaMcpRoutes = Layer.mergeAll(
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

## What `makeOktaTokenVerifier` checks

`makeOktaTokenVerifier` validates Okta Custom Authorization Server access tokens against `${issuer}/v1/keys` (or an explicit `jwksUri` / `localJwks`) and enforces:

- Protected header `typ` is `JWT` (or `application/jwt`).
- `iss` matches the normalized Custom Authorization Server issuer URL (trailing slashes stripped).
- `aud` is a single scalar string matching `canonicalizeResourceUri(options.audience)`.
- `sub` and `cid` are non-empty strings (`cid` is mapped to `McpPrincipalData.clientId`).
- `scp` is an array of non-empty strings (mapped to `McpPrincipalData.scopes`).
- Optional `jti` is a string when present, and optional `introspect` returns `true`.

Requiring exact resource `aud`, `cid`, and `scp` also rejects Okta ID tokens (whose `aud` is the client ID and which carry neither `cid` nor `scp`).

`makeOktaTokenVerifier` accepts the same optional `jwksUri`, `localJwks`, `clockToleranceSeconds`, `introspect`, and `logger` options as `makeJwtTokenVerifier`.

## Okta specifics and troubleshooting

### Dedicated Custom Authorization Server vs `default`

Every Okta Custom Authorization Server has a single configured **Audience**. The built-in `default` server uses `api://default` unless changed. Creating a dedicated Custom Authorization Server whose Audience matches your canonical MCP URI (`https://mcp.example.com/mcp`) prevents tokens issued for other internal APIs from being replayed against your MCP server.

### Immediate revocation via `/v1/introspect`

Local JWT validation honors the token until `exp`. If you need immediate revocation when an Okta admin revokes a session or token, pass an `introspect` callback to `makeOktaTokenVerifier` that calls `POST ${OKTA_ISSUER}/v1/introspect` with your resource server's client credentials and returns `body.active === true`.

### Dynamic Client Registration

Okta exposes an OAuth 2.0 Dynamic Client Registration endpoint under `/oauth2/v1/clients`, which requires an API token or Okta OAuth 2.0 management token unless configured for your deployment. For internal or pre-registered MCP clients, register a Native or Web application in Okta with PKCE required and add its redirect URIs (including loopback URIs for desktop CLI clients).
