# Logging

`@yieldkit/mcp-auth` emits structured, secret-free events for authentication and authorization decisions. You can rely on Effect's ambient logger with zero configuration, or provide your own logger instance.

## Resolution order

When an event is emitted, `@yieldkit/mcp-auth` picks the first available logger:

1. `config.logger` passed to `makeMcpAuthMiddleware`, `makeJwtTokenVerifier`, or `makeOktaTokenVerifier`.
2. `McpAuthLoggerService` provided in the Effect fiber context via `makeMcpAuthLoggerLayer(logger)`.
3. `defaultMcpAuthLogger`, which calls `Effect.logWithLevel` and `Effect.annotateLogs`. If your app provides `@yieldkit/logger` (`LoggerLive`) or any Effect `Logger`, logs flow straight into it automatically.

Every logger call is fault-isolated: if a custom logger throws synchronously or returns a failing Effect, the error is swallowed so logging can never break authentication or return a `500`.

## Passing your own logger instance

`McpAuthLogger` accepts optional `debug`, `info`, `warn`, and `error` methods. Each method receives `(message, fields?)` and may return `void` or `Effect.Effect<void>`:

```ts
import { makeMcpAuthMiddleware, type McpAuthLogger } from '@yieldkit/mcp-auth';

// Example wrapping Pino, Winston, or any structured logger instance
const pinoAdapter = (pino: {
  debug: (obj: Record<string, unknown>, msg: string) => void;
  warn: (obj: Record<string, unknown>, msg: string) => void;
}): McpAuthLogger => ({
  debug: (message, fields) => {
    pino.debug({ ...fields }, message);
  },
  warn: (message, fields) => {
    pino.warn({ ...fields }, message);
  },
});

const auth = makeMcpAuthMiddleware({
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  toolkits: [NotesToolkit],
  logger: pinoAdapter(myPinoInstance),
});
```

Omitted methods are skipped silently, so passing `{ warn, error }` records only warnings and errors.

## Providing a logger through an Effect `Layer`

To share one logger instance across multiple middlewares or verifiers without threading `config.logger` everywhere, merge `makeMcpAuthLoggerLayer(myLogger)` into your application layer so `McpAuthLoggerService` stays in the fiber context at request time:

```ts
import { makeMcpAuthLoggerLayer } from '@yieldkit/mcp-auth';
import { Layer } from 'effect';

const AppLive = Layer.mergeAll(mcpRoutes, metadataRoutes, makeMcpAuthLoggerLayer(myLogger));
```

## Adapting a specific Effect `Logger` instance

Use `fromEffectLogger` to route auth events to a dedicated Effect `Logger.Logger` (for example a `@yieldkit/logger` `makeJsonLogger` or `makeTestLogger().logger`) without altering the fiber's global logger:

```ts
import { makeJsonLogger } from '@yieldkit/logger';
import { fromEffectLogger, makeMcpAuthMiddleware } from '@yieldkit/mcp-auth';

const authLogger = fromEffectLogger(makeJsonLogger({ service: 'mcp-auth' }), {
  minLevel: 'Debug',
});

const auth = makeMcpAuthMiddleware({
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  toolkits: [NotesToolkit],
  logger: authLogger,
});
```

Pass `noopMcpAuthLogger` to silence authentication logs completely.

## Emitted events

Raw Bearer tokens, `Authorization` headers, and URL query strings are never included in any event.

| Event                                       | Level   | Fields                                                                                            |
| ------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------- |
| `mcp.auth.authenticated`                    | `debug` | `resource`, `method`, `path`, `subject`, `clientId`, `scopes`, `targets`, optional `jti`          |
| `mcp.auth.missing_token`                    | `debug` | `resource`, `method`, `path`                                                                      |
| `mcp.auth.malformed_header`                 | `warn`  | `resource`, `method`, `path`                                                                      |
| `mcp.auth.token_invalid`                    | `warn`  | `resource`, `method`, `path`, `code`, `reason`                                                    |
| `mcp.auth.introspection_inactive`           | `warn`  | `resource`, `subject`, `clientId`, optional `jti`                                                 |
| `mcp.auth.insufficient_scope`               | `warn`  | `resource`, `method`, `path`, `subject`, `clientId`, `targets`, `missingScopes`, `requiredScopes` |
| `mcp.auth.header_target_mismatch`           | `warn`  | `resource`, `method`, `path`, `reason`                                                            |
| `mcp.auth.anonymous`                        | `debug` | `resource`, `method`, `path`, `targets`                                                           |
| `mcp.auth.unknown_tool`                     | `warn`  | `resource`, `method`, `path`, `subject`, `clientId`, `targets`, `tool`                            |
| `mcp.auth.insufficient_user_authentication` | `warn`  | `resource`, `method`, `path`, `subject`, `clientId`, `targets`, `acrValues`, `maxAge`             |
| `mcp.auth.unconfigured_tool`                | `warn`  | `resource`, `tool`                                                                                |
| `mcp.auth.anonymous_protected_tool`         | `warn`  | `resource`, `tool`                                                                                |
| `mcp.auth.dpop_rejected`                    | `warn`  | `resource`, `method`, `path`, `scheme`, `code`, `reason`                                          |
| `mcp.auth.dpop_nonce_unavailable`           | `warn`  | `resource`                                                                                        |
