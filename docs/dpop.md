# DPoP (RFC 9449)

A Bearer token works for whoever holds it. With DPoP, the authorization server binds the access token to a key pair the client holds, and the client signs a short-lived proof for every request. A stolen token is useless without the private key.

Set `dpop` on the auth config to accept DPoP:

```ts
import { McpAuth, McpPrincipal } from '@yieldkit/mcp-auth';
import { Schema } from 'effect';
import { Tool, Toolkit } from 'effect/ai';

// Needs a DPoP-bound token, even while other tools accept Bearer tokens.
const TransferFunds = Tool.make('transfer_funds', {
  parameters: Schema.Struct({ amount: Schema.Number }),
  success: Schema.Struct({ id: Schema.String }),
  dependencies: [McpPrincipal],
})
  .annotate(McpAuth.Scopes, ['payments:write'])
  .annotate(McpAuth.DPoP, true);

const authConfig = {
  resource: 'https://mcp.example.com/mcp',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['notes:read'],
  toolkits: [NotesToolkit, PaymentsToolkit],
  dpop: {},
};
```

| You want                 | Write                                              | A Bearer caller gets                   |
| ------------------------ | -------------------------------------------------- | -------------------------------------- |
| Accept DPoP and Bearer   | `dpop: {}`                                         | served, unless its token is DPoP-bound |
| DPoP for one tool        | `.annotate(McpAuth.DPoP, true)`                    | `401` with a `DPoP` challenge          |
| DPoP for a whole toolkit | `McpAuth.toolkit(PaymentsToolkit, { dpop: true })` | `401` with a `DPoP` challenge          |
| DPoP for everything      | `dpop: { required: true }`                         | `401` with a `DPoP` challenge          |

`McpAuth.DPoP` without `dpop` on the config throws at startup, as does `McpAuth.DPoP` on a public tool or annotated with anything but `true`.

`required: true` applies to every request that carries a token. Tools annotated `McpAuth.Public` still answer anonymous callers; to put them behind DPoP too, remove the `Public` annotation.

## What is checked

A request using `Authorization: DPoP <token>` must also send a `DPoP` header with a proof. After the access token itself verifies, the middleware checks everything RFC 9449 §4.3 requires:

- exactly one proof, a JWT with `typ: dpop+jwt`
- an asymmetric `alg` from `dpop.algorithms` (`ES256`, `PS256`, `RS256` and `EdDSA` by default); `none` and HMAC are never accepted
- a public `jwk` header that verifies the signature; a private key is rejected
- the key's SHA-256 thumbprint equals the token's `cnf.jkt` claim
- `htm` equals the request method, and `htu` the request URI without query and fragment; an `htu` with userinfo, a query or a fragment is rejected
- `iat` at most `proofMaxAgeSeconds` old (60) and at most `clockSkewSeconds` in the future (5)
- `ath` is the hash of the access token
- `nonce` is one the server issued, when nonces are on
- `jti` was not used before

The proof's `htu` is compared with the origin of `resource` plus the request path as it reached the server, router prefixes included, so a proxy that rewrites the host doesn't break proofs. A proxy that strips a path prefix does: mount the server at the same path it is published at. Both sides are normalized first (case of scheme and host, default ports, percent-encoding of unreserved characters), so `/%6Dcp` matches `/mcp`, but `/m%2Fcp` doesn't match `/m/cp`.

A DPoP-bound token (one with `cnf.jkt`) sent with the `Bearer` scheme is rejected, as RFC 9449 §7.2 requires. Without `dpop` on the config the `DPoP` scheme is not accepted and bound tokens are treated as ordinary Bearer tokens.

Handlers read the verified key on `principal.dpopKeyThumbprint`. It is set only after the proof checks pass; a value a token verifier puts there is discarded.

## Challenges

| Situation                        | `WWW-Authenticate`                                                                               |
| -------------------------------- | ------------------------------------------------------------------------------------------------ |
| No token, DPoP optional          | `Bearer scope="…", resource_metadata="…", DPoP scope="…", algs="ES256 …", resource_metadata="…"` |
| No token, DPoP required          | `DPoP scope="…", algs="…", resource_metadata="…"`                                                |
| No token, `McpAuth.DPoP` tool    | `DPoP scope="…", algs="…", resource_metadata="…"`                                                |
| Bad or missing proof             | `DPoP error="invalid_dpop_proof", error_description="…", algs="…", resource_metadata="…"`        |
| Bearer where DPoP is needed      | `DPoP error="invalid_token", error_description="…", algs="…", resource_metadata="…"`             |
| Missing scopes on a DPoP request | `DPoP error="insufficient_scope", scope="…", algs="…", resource_metadata="…"` (`403`)            |

An invalid or expired token sent to a tool that needs DPoP also gets only a `DPoP` challenge, so the client doesn't retry with another Bearer token.

The protected resource metadata lists `dpop_signing_alg_values_supported` and `dpop_bound_access_tokens_required`.

## Replay protection

Every proof's `jti` is remembered, keyed by the proof key's thumbprint, until the proof expires. The default store, `makeMemoryDPoPReplayCache()`, lives in one process and holds 100,000 entries. When it is full of unexpired entries it rejects new proofs with `503` rather than forget one that could then be replayed.

When several instances serve the same clients, a proof replayed against another instance isn't caught. Pass a shared store:

```ts
import type { DPoPReplayCache } from '@yieldkit/mcp-auth';

const replayCache: DPoPReplayCache = {
  // true when the key was new; set it with an expiry, atomically (for example SET NX EXAT in Redis)
  remember: (key, expiresAtSeconds) => redisSetIfAbsent(key, expiresAtSeconds),
};

const authConfig = { ...config, dpop: { replayCache } };
```

`expiresAtSeconds` is a whole number of Unix seconds: the first second at which the key may be forgotten. A store that fails or dies makes the request fail with `503`.

## Server nonces

Nonces (RFC 9449 §8) limit how far ahead a client can create proofs. Provide them with `dpop.nonce`:

```ts
import type { DPoPNonceProvider } from '@yieldkit/mcp-auth';

const nonce: DPoPNonceProvider = {
  current: currentNonce, // Effect<string>: the nonce clients should use next
  isValid: (value) => isRecentNonce(value), // Effect<boolean>
};
```

A proof without a valid nonce gets `401` with `error="use_dpop_nonce"` and the nonce in a `DPoP-Nonce` header. Successful DPoP responses carry the next nonce in `DPoP-Nonce` too. Responses with a nonce are sent with `Cache-Control: no-store`.

When `current` fails, a request that needs a nonce challenge gets `503`. A request that already succeeded keeps its result and goes out without `DPoP-Nonce`, and the middleware logs `mcp.auth.dpop_nonce_unavailable`. `mcpAuthCorsMiddleware` allows the `DPoP` request header and exposes `DPoP-Nonce` by default.

## Authorization server and client support

Your authorization server has to issue DPoP-bound tokens with `cnf.jkt`, and your MCP clients have to send proofs. The MCP specification doesn't require DPoP, so check the clients you support before setting `required: true`.
