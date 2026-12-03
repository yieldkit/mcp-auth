import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * How long `npm install` of the tarball may take on a cold cache.
 */
const INSTALL_TIMEOUT_MS = 300_000;

/**
 * How long one consumer type-check or runtime execution may take.
 */
const COMMAND_TIMEOUT_MS = 120_000;

/**
 * TypeScript sources other than declarations, which must not ship in the tarball.
 */
const TYPESCRIPT_SOURCE_PATTERN = /(?<!\.d)\.(ts|tsx)$/;

/**
 * The repository the tarball was packed from.
 */
const root = resolve(import.meta.dirname, '..');

/**
 * The tarball supplied by CI or a local `pnpm pack` command.
 */
const tarball = process.argv[2];
assert.ok(tarball, 'Usage: pnpm test:package /absolute/path/to/mcp-auth.tgz');

/**
 * The manifest of the checkout, which the packed tarball must match.
 */
const sourceManifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

/**
 * Reads the version of a dependency installed in this checkout so the consumer runs the same
 * versions CI tested against.
 */
const installedVersion = (name) =>
  JSON.parse(readFileSync(join(root, 'node_modules', name, 'package.json'), 'utf8')).version;

/**
 * Isolated consumer project outside the checkout, removed when the script exits.
 */
const consumer = mkdtempSync(join(tmpdir(), 'mcp-auth-package-'));
process.on('exit', () => rmSync(consumer, { recursive: true, force: true }));

writeFileSync(
  join(consumer, 'package.json'),
  JSON.stringify({ name: 'consumer', private: true, type: 'module' }, null, 2),
);

execFileSync(
  'npm',
  [
    'install',
    '--no-audit',
    '--no-fund',
    '--ignore-scripts',
    resolve(tarball),
    `effect@${installedVersion('effect')}`,
    `typescript@${installedVersion('typescript')}`,
    `@types/node@${installedVersion('@types/node')}`,
  ],
  {
    cwd: consumer,
    stdio: 'inherit',
    timeout: INSTALL_TIMEOUT_MS,
  },
);

/**
 * Where npm installed the package under test inside the consumer.
 */
const installed = join(consumer, 'node_modules', sourceManifest.name);

/**
 * The manifest npm installed from the tarball.
 */
const manifest = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
assert.equal(manifest.version, sourceManifest.version);

for (const section of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
  for (const version of Object.values(manifest[section] ?? {})) {
    assert.ok(
      !version.startsWith('catalog:') && !version.startsWith('workspace:'),
      'pnpm must resolve catalog and workspace versions before publishing',
    );
  }
}

/**
 * Every path inside the installed package.
 */
const shipped = readdirSync(installed, { recursive: true }).map(String);

/**
 * Shipped TypeScript sources, which must be empty.
 */
const sources = shipped.filter((name) => TYPESCRIPT_SOURCE_PATTERN.test(name));
assert.deepEqual(sources, [], 'The package must not ship TypeScript sources');
assert.ok(!shipped.some((name) => name.includes('.test.')), 'The package must not ship tests');
assert.ok(
  !shipped.some((name) => name.includes('.fixture.')),
  'The package must not ship fixtures',
);

writeFileSync(
  join(consumer, 'smoke.ts'),
  `import {
  makeJwtTokenVerifier,
  makeOktaTokenVerifier,
  McpAuth,
  mcpAuthCorsMiddleware,
  McpPrincipal,
  protectedResourceMetadataRoutes,
  type McpAuthLogger,
} from '${sourceManifest.name}';
import { Effect, Layer, Schema } from 'effect';
import { McpProtocol, McpServer, Tool, Toolkit } from 'effect/ai';
import { HttpRouter, HttpServer } from 'effect/http';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

const RESOURCE = 'https://mcp.example.test/mcp';
const ISSUER = 'https://idp.example.test';

const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
const publicJwk = await exportJWK(publicKey);
const jwks = { keys: [{ ...publicJwk, kid: 'smoke-1', use: 'sig', alg: 'RS256' }] };

const loggedEvents: Array<string> = [];
const customLogger: McpAuthLogger = {
  debug: (message) => {
    loggedEvents.push(\`debug:\${message}\`);
  },
  warn: (message) => {
    loggedEvents.push(\`warn:\${message}\`);
  },
};

const WhoAmI = Tool.make('whoami', {
  description: 'Returns subject.',
  success: Schema.Struct({ subject: Schema.String }),
  dependencies: [McpPrincipal],
}).annotate(McpAuth.Scopes, ['notes:read']);
const SmokeToolkit = Toolkit.make(WhoAmI);

const config = {
  resource: RESOURCE,
  authorizationServer: ISSUER,
  requiredScopes: ['notes:read'],
  toolkits: [SmokeToolkit],
  verifier: makeJwtTokenVerifier({
    issuer: ISSUER,
    audience: RESOURCE,
    localJwks: jwks,
    logger: customLogger,
  }),
  logger: customLogger,
};

const registrations = McpServer.toolkit(SmokeToolkit).pipe(
  Layer.provide(McpAuth.authenticated.layer),
  Layer.provide(
    SmokeToolkit.toLayer({
      whoami: () =>
        Effect.gen(function* () {
          const principal = yield* McpPrincipal;
          return { subject: principal.subject };
        }),
    }),
  ),
);
const mcpRoutes = McpAuth.layerHttp({
  name: 'smoke-mcp',
  version: '1.0.0',
  path: '/mcp',
  protocols: [McpProtocol.v2026_07_28],
  registrations,
  auth: config,
}).pipe(Layer.provide(mcpAuthCorsMiddleware().layer));
const app = Layer.mergeAll(protectedResourceMetadataRoutes(config), mcpRoutes).pipe(
  Layer.provide(HttpServer.layerServices),
);
const web = HttpRouter.toWebHandler(app, { disableLogger: true });

try {
  const prm = await web.handler(
    new Request('https://mcp.example.test/.well-known/oauth-protected-resource/mcp'),
  );
  if (prm.status !== 200) {
    throw new Error(\`Expected 200 for PRM, got \${String(prm.status)}\`);
  }

  const unauth = await web.handler(new Request(RESOURCE, { method: 'POST' }));
  if (unauth.status !== 401 || !unauth.headers.get('www-authenticate')?.includes('resource_metadata=')) {
    throw new Error(\`Expected 401 with resource_metadata, got \${String(unauth.status)}\`);
  }

  const now = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({ client_id: 'smoke-client', scope: 'notes:read' })
    .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: 'smoke-1' })
    .setIssuer(ISSUER)
    .setAudience(RESOURCE)
    .setSubject('usr_smoke')
    .setIssuedAt(now)
    .setExpirationTime(now + 300)
    .sign(privateKey);

  const ok = await web.handler(
    new Request(RESOURCE, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-protocol-version': McpProtocol.v2026_07_28.protocolVersion,
        'mcp-method': 'tools/call',
        'mcp-name': 'whoami',
        authorization: \`Bearer \${token}\`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'whoami',
          arguments: {},
          _meta: {
            'io.modelcontextprotocol/protocolVersion': McpProtocol.v2026_07_28.protocolVersion,
            'io.modelcontextprotocol/clientCapabilities': {},
          },
        },
      }),
    }),
  );
  if (ok.status !== 200) {
    throw new Error(\`Expected 200 for authorized MCP call, got \${String(ok.status)}\`);
  }

  const okBody = await ok.json();
  const decodedWhoAmI = Schema.decodeUnknownSync(
    Schema.Struct({
      result: Schema.Struct({
        structuredContent: Schema.Struct({ subject: Schema.String }),
      }),
    }),
  )(okBody);
  if (decodedWhoAmI.result.structuredContent.subject !== 'usr_smoke') {
    throw new Error(
      \`Expected whoami subject usr_smoke, got \${decodedWhoAmI.result.structuredContent.subject}\`,
    );
  }

  if (
    !loggedEvents.includes('debug:mcp.auth.missing_token') ||
    !loggedEvents.includes('debug:mcp.auth.authenticated')
  ) {
    throw new Error(\`Expected custom logger events, got \${JSON.stringify(loggedEvents)}\`);
  }

  const oktaIssuer = 'https://dev-123456.okta.test/oauth2/aus1234567890abcdef';
  const oktaVerifier = makeOktaTokenVerifier({
    issuer: oktaIssuer,
    audience: RESOURCE,
    localJwks: jwks,
  });
  const oktaToken = await new SignJWT({ cid: '0oa_smoke_client', scp: ['notes:read'] })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: 'smoke-1' })
    .setIssuer(oktaIssuer)
    .setAudience(RESOURCE)
    .setSubject('00u_smoke_user')
    .setIssuedAt(now)
    .setExpirationTime(now + 300)
    .sign(privateKey);
  const oktaPrincipal = await Effect.runPromise(oktaVerifier(oktaToken));
  if (oktaPrincipal.clientId !== '0oa_smoke_client' || oktaPrincipal.scopes[0] !== 'notes:read') {
    throw new Error(\`Unexpected Okta principal: \${JSON.stringify(oktaPrincipal)}\`);
  }
} finally {
  await web.dispose();
}
`,
);

/**
 * Shared child-process options for consumer verification.
 */
const options = {
  /**
   * Run inside the temporary consumer project so the installed tarball resolves.
   */
  cwd: consumer,

  /**
   * Forward compiler and runtime output to the test log.
   */
  stdio: 'inherit',

  /**
   * Fail instead of hanging on a stuck subprocess.
   */
  timeout: COMMAND_TIMEOUT_MS,
};

/**
 * Node binary for Node smoke runs (even when this script is invoked under Bun).
 */
const node = process.versions.bun === undefined ? process.execPath : 'node';

/**
 * Whether Bun is installed on `PATH`.
 */
const hasBun = spawnSync('bun', ['--version'], { stdio: 'ignore' }).status === 0;

execFileSync(
  join(consumer, 'node_modules/.bin/tsc'),
  [
    '--ignoreConfig',
    '--noEmit',
    '--strict',
    '--exactOptionalPropertyTypes',
    '--skipLibCheck',
    '--allowImportingTsExtensions',
    '--target',
    'ES2025',
    '--module',
    'nodenext',
    '--moduleResolution',
    'nodenext',
    '--types',
    'node',
    'smoke.ts',
  ],
  options,
);

execFileSync(node, ['smoke.ts'], options);
if (hasBun) {
  execFileSync('bun', ['smoke.ts'], options);
} else {
  console.log('Bun is not on the PATH; skipped the Bun smoke run.');
}

console.log(`Package smoke test passed for ${manifest.name}@${manifest.version}.`);
