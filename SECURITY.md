# Security policy

## Supported versions

Security fixes go into the latest published version of `@yieldkit/mcp-auth`. Upgrade to the newest release before reporting an issue that may already be fixed.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use [GitHub private vulnerability reporting](https://github.com/yieldkit/mcp-auth/security/advisories/new) to share the details with the maintainer.

Include the affected version, the `effect` version, the runtime (Node or Bun), reproduction steps and the expected impact. Do not include real tokens, private keys, hosts or personal data in the report; use made-up values.

## Scope

Most useful are reports where `@yieldkit/mcp-auth` breaks a guarantee in its [token verification](docs/token-verification.md), [middleware](docs/middleware.md) or [logging](docs/logging.md) documentation:

- An access token with a wrong signature, wrong `typ`, wrong `iss`, missing/mismatched scalar `aud`, expired `exp`, or rejected `introspect` result is accepted.
- A tool runs with less protection than its `McpAuth` annotations or its `McpAuth.toolkit` rules declare, for example through header spoofing (`Mcp-Name`), legacy MCP protocol requests, JSON-RPC batch payloads, or a tool registered under the same name as a configured one.
- A DPoP proof is accepted although it fails a check in the [DPoP documentation](docs/dpop.md), is replayed, or is bound to a different key than the access token, or a DPoP-bound token is accepted with the `Bearer` scheme.
- A raw Bearer access token or `Authorization` header appears in a log record or error response.
- Unsanitized characters can inject headers via `WWW-Authenticate`.
