# Contributing

Thanks for helping improve `@yieldkit/mcp-auth`.

## Setup

Use Node.js 22.19+, 24.11+ or 26+ and the pnpm version declared in `package.json` (`devEngines`). Install [Bun](https://bun.sh) too if you want `test:package` to run the Bun checks locally; CI always runs them.

```bash
pnpm install
pnpm check
pnpm test
```

`pnpm check` formats, lints and type-checks through `effect-tsgo`, which adds Effect's type-aware rules to `vp check`. The lint preset is [`@yieldkit/oxlint-config`](https://github.com/yieldkit/oxlint-config).

## Layout

- `src/index.ts`: the public API of `@yieldkit/mcp-auth`. Anything not exported here is internal.
- `src/<module>.ts`: one concern per file, with `<module>.test.ts` next to it. `src/mcp-auth.fixture.ts` holds shared signing and server test helpers.
- `docs/`: one page per topic, linked from `README.md`.

## Tests

Unit and integration tests drive `McpServer.layerHttp` and `HttpRouter.toWebHandler` in-process with ephemeral RS256 keys (`localJwks`), so they run fast and never touch external networks.

## Security-sensitive changes

`docs/token-verification.md`, `docs/middleware.md`, `docs/protected-resource-metadata.md`, and `docs/logging.md` are the contract. A change to JWT `typ` or `aud` validation, `Mcp-Name` reconciliation, `WWW-Authenticate` header escaping, CORS headers, or log fields needs a test that fails without it.

## Before opening a pull request

```bash
pnpm check
pnpm test
pnpm pack --out /tmp/mcp-auth.tgz
pnpm test:package /tmp/mcp-auth.tgz
```

`test:package` installs the packed tarball into a temporary project, checks that no TypeScript sources or unresolved `catalog:` ranges ship, type-checks a consumer with strict `tsc`, and runs an end-to-end verification script on Node and, when installed, on Bun.

## Commits and releases

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`).

To release, bump `version` in `package.json` on `main`, wait for CI to pass, then publish a GitHub release tagged `v<version>`. The publish workflow checks the tag matches `package.json` and CI passed for that commit, then publishes to npm with trusted publishing and provenance.
