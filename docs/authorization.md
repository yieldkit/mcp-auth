# Authorizing tools

Every auth rule lives on the tool it protects, as an Effect tool annotation. Nothing is keyed by a tool name string, so renaming a tool can't detach it from its rule.

| You want                                      | Write                                                          | A caller without it gets                              |
| --------------------------------------------- | -------------------------------------------------------------- | ----------------------------------------------------- |
| A signed-in user (the default)                | nothing                                                        | `401` with `scope` and `resource_metadata`            |
| No sign-in at all                             | `.annotate(McpAuth.Public, true)`                              | runs anonymously                                      |
| Extra scopes                                  | `.annotate(McpAuth.Scopes, ['notes:write'])`                   | `403` with `error="insufficient_scope"`               |
| A recent or stronger login (RFC 9470)         | `.annotate(McpAuth.StepUp, { acrValues: [...], maxAge: 300 })` | `401` with `error="insufficient_user_authentication"` |
| A DPoP-bound token (RFC 9449)                 | `.annotate(McpAuth.DPoP, true)`, plus `dpop` on the config     | `401` with a `DPoP` challenge                         |
| The same scopes or step-up on a whole toolkit | `McpAuth.toolkit(AdminToolkit, { scopes: [...] })`             | the same `403` or `401`                               |

`requiredScopes` on the middleware config applies to every request that is not a public tool call, including resource reads and prompts.

## A complete server

```ts
import {
  McpAuth,
  McpOptionalPrincipal,
  McpPrincipal,
  protectedResourceMetadataRoutes,
} from '@yieldkit/mcp-auth';
import { Effect, Layer, Option, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';

const MFA = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';

// Anyone may call this. It reads the caller through McpOptionalPrincipal.
const ServiceStatus = Tool.make('service_status', {
  success: Schema.Struct({ ok: Schema.Boolean, caller: Schema.NullOr(Schema.String) }),
  dependencies: [McpOptionalPrincipal],
}).annotate(McpAuth.Public, true);

// No annotation: needs a valid token with the base scopes.
const ListNotes = Tool.make('list_notes', {
  success: Schema.Array(Schema.String),
  dependencies: [McpPrincipal],
});

// Needs notes:write on top of the base scopes.
const CreateNote = Tool.make('create_note', {
  parameters: Schema.Struct({ title: Schema.String }),
  success: Schema.Struct({ id: Schema.String }),
  dependencies: [McpPrincipal],
}).annotate(McpAuth.Scopes, ['notes:write']);

// Needs notes:write and a multi-factor login from the last 5 minutes.
const DeleteAllNotes = Tool.make('delete_all_notes', {
  success: Schema.Struct({ deleted: Schema.Number }),
  dependencies: [McpPrincipal],
})
  .annotate(McpAuth.Scopes, ['notes:write'])
  .annotate(McpAuth.StepUp, { acrValues: [MFA], maxAge: 300 });

// Every tool in here needs notes:admin, including tools added later.
const PurgeNotes = Tool.make('purge_notes', {
  success: Schema.Struct({ purged: Schema.Number }),
  dependencies: [McpPrincipal],
});

const PublicToolkit = Toolkit.make(ServiceStatus);
const NotesToolkit = Toolkit.make(ListNotes, CreateNote, DeleteAllNotes);
const AdminToolkit = Toolkit.make(PurgeNotes);

const authConfig = {
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['notes:read'],
  toolkits: [
    PublicToolkit,
    NotesToolkit,
    McpAuth.toolkit(AdminToolkit, { scopes: ['notes:admin'] }),
  ],
};

const registrations = Layer.mergeAll(
  McpServer.toolkit(PublicToolkit).pipe(
    Layer.provide(
      PublicToolkit.toLayer({
        service_status: () =>
          Effect.map(McpOptionalPrincipal, (caller) => ({
            ok: true,
            caller: Option.match(caller, { onNone: () => null, onSome: (p) => p.subject }),
          })),
      }),
    ),
  ),
  McpServer.toolkit(NotesToolkit).pipe(
    Layer.provide(McpAuth.authenticated.layer),
    Layer.provide(NotesHandlers),
  ),
  McpServer.toolkit(AdminToolkit).pipe(
    Layer.provide(McpAuth.authenticated.layer),
    Layer.provide(AdminHandlers),
  ),
);

export const McpAppRoutes = Layer.mergeAll(
  protectedResourceMetadataRoutes(authConfig),
  McpAuth.layerHttp({
    name: 'notes-mcp',
    version: '1.0.0',
    path: '/mcp',
    protocols: [McpProtocol.v2026_07_28, McpProtocol.v2025_11_25],
    registrations,
    auth: authConfig,
  }),
);
```

`NotesHandlers` and `AdminHandlers` are ordinary `Toolkit.toLayer` handler layers that `yield* McpPrincipal`.

`McpAuth.layerHttp` is `McpServer.layerHttp` with an `auth` option. Besides checking tokens over HTTP, it installs a guard that checks, when a tool runs, that it is the tool whose annotations were enforced.

The metadata document lists `scopes_supported: ["notes:read", "notes:write", "notes:admin"]`, worked out from `requiredScopes` and the annotations. There is no separate `scopesSupported` list to keep in sync.

## What the compiler and startup catch

The design aims to turn every wiring mistake into a compile error, a startup error, or a rejected request. None of them leads to a tool running with less protection than it declares.

| Mistake                                                                         | What happens                                                                                                                                                                                                       |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A tool reads `McpPrincipal` but its toolkit lacks `McpAuth.authenticated`       | Compile error: the app layer still requires `McpPrincipal`. With `HttpRouter.toWebHandler`, for example, `web.handler(request)` then demands a context argument.                                                   |
| A public tool reads `McpPrincipal`                                              | Same compile error, as long as public tools live in a toolkit without `McpAuth.authenticated` (see below). In a toolkit with it, anonymous calls fail with a JSON-RPC `InvalidRequest` error.                      |
| `McpAuth.StepUp` with neither `acrValues` nor `maxAge`                          | Compile error.                                                                                                                                                                                                     |
| You forget to annotate a tool                                                   | It needs a signed-in user with the base scopes. Only `McpAuth.Public` opens a tool up.                                                                                                                             |
| A toolkit is registered on the server but missing from `toolkits`               | Its tool calls are rejected with `400 Bad Request` (`invalid_request`) and a `mcp.auth.unknown_tool` warning.                                                                                                      |
| A toolkit missing from `toolkits` registers a tool under a configured name      | Effect keeps the last registration, so it replaces the configured tool. The guard sees different annotations and fails the call with a JSON-RPC `InvalidRequest` error and a `mcp.auth.unconfigured_tool` warning. |
| `McpAuth.Public` annotated with `false`                                         | Throws at startup. `Tool.annotate` doesn't narrow the value to `true`, so this compiles.                                                                                                                           |
| A config still passes `toolScopes` or `scopesSupported` from an earlier release | Throws at startup, even when the config object is built elsewhere and TypeScript can't flag the extra field.                                                                                                       |
| `McpAuth.Public` together with `McpAuth.Scopes` or `McpAuth.StepUp`             | `McpAuth.layerHttp` throws at startup.                                                                                                                                                                             |
| `McpAuth.Public` on a tool inside `McpAuth.toolkit(...)`                        | Throws at startup.                                                                                                                                                                                                 |
| A tool sets its own `McpAuth.StepUp` inside a toolkit that sets `stepUp`        | Throws at startup, so a tool can't weaken its toolkit's step-up.                                                                                                                                                   |
| Two toolkits contain a tool with the same name                                  | Throws at startup.                                                                                                                                                                                                 |
| A scope or `acr` value with a space or a quote                                  | Throws at startup.                                                                                                                                                                                                 |
| A tool is renamed                                                               | Nothing to update: the rule moves with the tool.                                                                                                                                                                   |

Put public tools in their own toolkit. A toolkit that mixes public and protected tools can't have `McpAuth.authenticated` attached without breaking its public tools for anonymous callers. If you do mix them, a public tool still runs, but only for callers that send a valid token.

## Public tools

When at least one tool is annotated `McpAuth.Public`, a request without a token is accepted when every JSON-RPC message in it is one of:

- `initialize`, `notifications/initialized`, `ping`, `server/discover`, or `tools/list`
- `tools/call` for a public tool

Anything else gets the usual `401`. That includes resource reads, prompts, `GET` streams, a batch mixing a public and a protected call, and calls to unknown tools. A request that does send a token must send a valid one, even for a public tool. An expired token is rejected, not ignored.

A `DELETE` that ends a legacy session is also accepted without a token, so an anonymous client can close the session it opened. Effect checks the session id.

The `scope` in a `401` tells the client what to request, so it differs between a known tool, which lists its scopes, and an unknown one, which lists only `requiredScopes`. Tool names and their scopes are therefore visible without a token, as they are through `tools/list`. Don't put anything secret in them.

Anonymous callers see every tool in `tools/list`, protected ones included. MCP clients need that list to know which calls will ask the user to sign in.

With no public tools, every request needs a token.

## Scopes

`McpAuth.Scopes` lists the scopes a tool needs on top of `requiredScopes`. A call without them gets:

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope", scope="notes:read notes:write", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

The `scope` parameter lists the scopes the token already has plus the missing ones, so a client that re-authorizes with it keeps its existing grants. A call with no token at all gets a `401` whose `scope` lists what the call needs, so the client can request those scopes in its first authorization.

## Step-up authentication (RFC 9470)

`McpAuth.StepUp` checks two claims of the access token:

- `acrValues`: the `acr` claim must equal one of them.
- `maxAge`: the `auth_time` claim must be at most this many seconds old. An `auth_time` more than 60 seconds in the future fails too, so a clock that runs ahead or a timestamp in milliseconds can't pass.

Set one or both. A token that fails either check gets:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="A stronger or more recent authentication is required for this operation.", acr_values="http://schemas.openid.net/pape/policies/2007/06/multi-factor", max_age="300", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

The client is expected to send the user back to the authorization server with `acr_values` and `max_age` in the authorization request. When the token is also missing scopes, the same challenge carries a `scope` parameter, so one round trip fixes both. When a JSON-RPC batch calls several step-up tools, the challenge asks for the `acr` values all of them accept and the smallest `max_age`.

Two things have to be true for this to work end to end:

1. **Your authorization server must put `acr` and `auth_time` in access tokens.** OpenID Connect defines them for ID tokens, and many servers leave them out of access tokens by default. Check your server's documentation for how to include them, and decode a real token to confirm before relying on step-up.
2. **Your MCP client must understand `insufficient_user_authentication`.** The MCP specification describes scope step-up (`insufficient_scope`), but not RFC 9470. Clients that don't know this error treat it as a plain `401` and may start a normal sign-in without asking for the stronger login. Test with the clients you support.

## Rules for a whole toolkit

`McpAuth.toolkit(toolkit, { scopes, stepUp, dpop })` applies rules to every tool of a toolkit, including tools added later:

```ts
toolkits: [
  NotesToolkit,
  McpAuth.toolkit(AdminToolkit, {
    scopes: ['notes:admin'],
    stepUp: { acrValues: [MFA], maxAge: 600 },
  }),
];
```

A tool in the toolkit needs the toolkit's scopes plus its own `McpAuth.Scopes`. Tool annotations can only add to the toolkit's rules: a public tool or a second step-up inside the toolkit throws at startup.

Effect toolkits have no annotation slot of their own, which is why toolkit rules go on the `toolkits` entry rather than on the toolkit.

## Reading the caller in a handler

| Service                | Available in                                   | Value                                       |
| ---------------------- | ---------------------------------------------- | ------------------------------------------- |
| `McpPrincipal`         | toolkits with `McpAuth.authenticated` attached | the verified token's claims                 |
| `McpOptionalPrincipal` | every handler behind `McpAuth.layerHttp`       | `Option.some(principal)` or `Option.none()` |

`McpAuth.authenticated` fails with a JSON-RPC `InvalidRequest` error if it ever runs without a verified caller. The HTTP middleware normally rejects such requests first.

The step-up claims are available on `principal.claims['acr']` and `principal.claims['auth_time']` if a handler needs them.

## Resources and prompts

Effect's `McpServer.resource` takes no annotations, and resource templates match dynamic URIs. So resources and prompts are protected by `requiredScopes` only: they always need a valid token with the base scopes, and are never public.
