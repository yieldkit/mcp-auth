# Token verification

`makeJwtTokenVerifier` builds an RFC 9068 `at+jwt` verifier backed by `jose`. For Okta Custom Authorization Servers (which emit `typ: "JWT"`, `cid`, and array `scp`), use the built-in `makeOktaTokenVerifier` described in [Securing with Okta](okta.md).

## Checks enforced

Every presented Bearer token must satisfy all of the following:

1. Non-empty token string and valid JWS signature against the configured JWKS (`localJwks`, `jwksUri`, or `${issuer.replace(/\/+$/, '')}/jwks`).
2. Protected header `typ` is `at+jwt` or `application/at+jwt` (case-insensitive). Generic `JWT` or ID tokens are rejected.
3. `iss` exactly matches `options.issuer`.
4. `aud` is a single scalar string matching `canonicalizeResourceUri(options.audience)`. Array `aud` claims (even single-element arrays) are rejected to enforce single-resource token binding.
5. `exp` is a finite number and not expired (respecting optional `clockToleranceSeconds`).
6. `sub` and `client_id` are non-empty strings.
7. Optional `scope` (when present) is a string split on whitespace; optional `jti` (when present) is a string.
8. If `options.introspect` is provided, it must return `true`.

## Options

| Option                  | Required | Description                                                                                                                     |
| ----------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`                | Yes      | Expected `iss` claim and base URL for default JWKS discovery.                                                                   |
| `audience`              | Yes      | Expected MCP resource URI (`aud`). Canonicalized via `canonicalizeResourceUri`.                                                 |
| `jwksUri`               | No       | Explicit remote JWKS URL. Defaults to `${issuer.replace(/\/+$/, '')}/jwks`, preserving path segments for path-prefixed issuers. |
| `localJwks`             | No       | In-memory `JSONWebKeySet` for offline verification and tests.                                                                   |
| `clockToleranceSeconds` | No       | Clock skew tolerance in seconds passed to `jose`.                                                                               |
| `introspect`            | No       | Active/revocation check `(token: string) => Effect.Effect<boolean>`.                                                            |
| `logger`                | No       | Optional `McpAuthLogger` receiving `mcp.auth.introspection_inactive` events.                                                    |

## Custom verifiers

To verify opaque tokens or delegate to an external introspection endpoint, pass a `verifier` function on `McpAuthConfig`:

```ts
import { McpTokenVerificationError, type McpTokenVerifier } from '@yieldkit/mcp-auth';
import { Effect } from 'effect';

const opaqueVerifier: McpTokenVerifier = (token) =>
  Effect.fail(
    new McpTokenVerificationError({
      code: 'invalid_token',
      reason: `Replace with introspection lookup (${String(token.length)} bytes)`,
    }),
  );
```

Error codes on `McpTokenVerificationError` map directly to HTTP responses:

- `missing_token` -> `401 Unauthorized` with `Bearer resource_metadata="..."`
- `invalid_token` -> `401 Unauthorized` with `Bearer error="invalid_token", ...`
- `insufficient_scope` -> `403 Forbidden` with `Bearer error="insufficient_scope", scope="...", ...`
- `temporarily_unavailable` -> `503 Service Unavailable` with `Cache-Control: no-store` (for remote JWKS or introspection outages)
