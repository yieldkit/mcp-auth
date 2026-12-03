import { makeTestLogger } from '@yieldkit/logger/testing';
import { Effect, Layer } from 'effect';
import { HttpRouter, HttpServer, HttpServerResponse } from 'effect/http';
import { beforeAll, describe, expect, it } from 'vite-plus/test';

import type {
  McpAuthLogFields,
  McpAuthLogger,
  McpAuthLogLevel,
  McpAuthLogMethod,
} from './logger.ts';
import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import { makeMcpAuthMiddleware } from './http-middleware.ts';
import { fromEffectLogger, makeMcpAuthLoggerLayer, noopMcpAuthLogger } from './logger.ts';
import {
  createSigningMaterial,
  createTestMcpHandler,
  makeToolCallRequest,
  mintToken,
  TEST_CLIENT_ID,
  TEST_ISSUER,
  TEST_RESOURCE,
  TEST_SUBJECT,
} from './mcp-auth.fixture.ts';
import { makeJwtTokenVerifier } from './token-verifier.ts';

const HTTP_OK = 200;
const HTTP_BAD_REQUEST = 400;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;

class ClassBasedLogger implements McpAuthLogger {
  readonly entries: Array<CapturedEntry> = [];

  debug(message: string, fields?: McpAuthLogFields): void {
    this.entries.push({ level: 'debug', message, fields });
  }

  warn(message: string, fields?: McpAuthLogFields): void {
    this.entries.push({ level: 'warn', message, fields });
  }
}

type CapturedEntry = {
  readonly level: McpAuthLogLevel;
  readonly message: string;
  readonly fields: McpAuthLogFields | undefined;
};

type MemoryLoggerFixture = {
  readonly entries: Array<CapturedEntry>;
  readonly logger: McpAuthLogger;
};

const createMemoryLogger = (): MemoryLoggerFixture => {
  const entries: Array<CapturedEntry> = [];
  const record = (level: McpAuthLogLevel) => (message: string, fields?: McpAuthLogFields) => {
    entries.push({ level, message, fields });
  };
  return {
    entries,
    logger: {
      debug: record('debug'),
      info: record('info'),
      warn: record('warn'),
      error: record('error'),
    },
  };
};

let material: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
});

describe('pluggable MCP auth logging', () => {
  it('routes auth lifecycle events to a custom synchronous logger instance without leaking tokens or query secrets', async () => {
    const { entries, logger } = createMemoryLogger();
    const web = createTestMcpHandler({ material, logger });
    try {
      const missingResponse = await web.handler(
        makeToolCallRequest({
          toolName: 'whoami',
          url: `${TEST_RESOURCE}?api_key=SUPER_SECRET_QUERY`,
        }),
      );
      expect(missingResponse.status).toBe(HTTP_UNAUTHORIZED);

      const readOnlyToken = await mintToken(material, { scope: 'notes:read', jti: 'jti_log_1' });
      const okResponse = await web.handler(
        makeToolCallRequest({ toolName: 'whoami', token: readOnlyToken }),
      );
      expect(okResponse.status).toBe(HTTP_OK);

      const forbiddenResponse = await web.handler(
        makeToolCallRequest({
          toolName: 'create_note',
          arguments: { title: 'Blocked' },
          token: readOnlyToken,
        }),
      );
      expect(forbiddenResponse.status).toBe(HTTP_FORBIDDEN);

      const mismatchResponse = await web.handler(
        makeToolCallRequest({
          toolName: 'create_note',
          arguments: { title: 'Mismatch' },
          mcpNameHeader: 'whoami',
          token: readOnlyToken,
        }),
      );
      expect(mismatchResponse.status).toBe(HTTP_BAD_REQUEST);

      const malformedResponse = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: { authorization: 'Basic dXNlcjpwYXNz' },
        }),
      );
      expect(malformedResponse.status).toBe(HTTP_UNAUTHORIZED);

      expect(entries.map((entry) => [entry.level, entry.message])).toEqual([
        ['debug', 'mcp.auth.missing_token'],
        ['debug', 'mcp.auth.authenticated'],
        ['warn', 'mcp.auth.insufficient_scope'],
        ['warn', 'mcp.auth.header_target_mismatch'],
        ['warn', 'mcp.auth.malformed_header'],
      ]);
      expect(entries[1]?.fields).toEqual({
        resource: TEST_RESOURCE,
        method: 'POST',
        path: '/mcp',
        subject: TEST_SUBJECT,
        clientId: TEST_CLIENT_ID,
        jti: 'jti_log_1',
        scopes: ['notes:read'],
        targets: ['whoami'],
      });

      const serialized = JSON.stringify(entries);
      expect(serialized).not.toContain(readOnlyToken);
      expect(serialized).not.toContain('SUPER_SECRET_QUERY');
      expect(serialized).not.toContain('dXNlcjpwYXNz');
    } finally {
      await web.dispose();
    }
  });

  it('supports Effect-returning custom logger methods and logs inactive introspection rejections', async () => {
    const entries: Array<CapturedEntry> = [];
    const effectLogger: McpAuthLogger = {
      warn: (message, fields) =>
        Effect.sync(() => {
          entries.push({ level: 'warn', message, fields });
        }),
    };
    const web = createTestMcpHandler({
      material,
      logger: effectLogger,
      introspect: () => Effect.succeed(false),
    });
    try {
      const token = await mintToken(material, { scope: 'notes:read', jti: 'jti_revoked_9' });
      const response = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
      expect(entries.map((entry) => entry.message)).toEqual([
        'mcp.auth.introspection_inactive',
        'mcp.auth.token_invalid',
      ]);
      expect(entries[0]?.fields).toEqual({
        resource: TEST_RESOURCE,
        subject: TEST_SUBJECT,
        clientId: TEST_CLIENT_ID,
        jti: 'jti_revoked_9',
      });
      expect(JSON.stringify(entries)).not.toContain(token);
    } finally {
      await web.dispose();
    }
  });

  it('resolves McpAuthLoggerService from the Effect layer when config.logger is omitted', async () => {
    const { entries, logger } = createMemoryLogger();
    const web = createTestMcpHandler({
      material,
      extraLayer: makeMcpAuthLoggerLayer(logger),
    });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const response = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(response.status).toBe(HTTP_OK);
      expect(entries.map((entry) => entry.message)).toEqual(['mcp.auth.authenticated']);
    } finally {
      await web.dispose();
    }
  });

  it('prefers explicit config.logger over McpAuthLoggerService in the Effect layer', async () => {
    const explicit = createMemoryLogger();
    const layered = createMemoryLogger();
    const web = createTestMcpHandler({
      material,
      logger: explicit.logger,
      extraLayer: makeMcpAuthLoggerLayer(layered.logger),
    });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const response = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(response.status).toBe(HTTP_OK);
      expect(explicit.entries.length).toBe(1);
      expect(layered.entries.length).toBe(0);
    } finally {
      await web.dispose();
    }
  });

  it('adapts an Effect Logger instance (such as @yieldkit/logger) via fromEffectLogger', async () => {
    const dedicated = makeTestLogger({ minLevel: 'Debug' });
    const ambient = makeTestLogger({ minLevel: 'Debug' });
    const web = createTestMcpHandler({
      material,
      logger: fromEffectLogger(dedicated.logger, { minLevel: 'Debug' }),
      extraLayer: ambient.layer,
      disableLogger: false,
    });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const response = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(response.status).toBe(HTTP_OK);
      expect(dedicated.records.map((record) => record.message)).toEqual(['mcp.auth.authenticated']);
      expect(dedicated.records[0]?.annotations).toMatchObject({
        resource: TEST_RESOURCE,
        subject: TEST_SUBJECT,
        clientId: TEST_CLIENT_ID,
      });
      expect(ambient.records.some((record) => record.message === 'mcp.auth.authenticated')).toBe(
        false,
      );
    } finally {
      await web.dispose();
    }
  });

  it('falls back to Effect ambient logging (including @yieldkit/logger) when no custom logger is provided', async () => {
    const ambient = makeTestLogger({ minLevel: 'Debug' });
    const web = createTestMcpHandler({
      material,
      extraLayer: ambient.layer,
      disableLogger: false,
    });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const response = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(response.status).toBe(HTTP_OK);
      expect(ambient.records.some((record) => record.message === 'mcp.auth.authenticated')).toBe(
        true,
      );
    } finally {
      await web.dispose();
    }
  });

  it('isolates throwing or failing custom loggers and supports noopMcpAuthLogger', async () => {
    const brokenLogger: McpAuthLogger = {
      debug: () => {
        throw new Error('sink unavailable');
      },
      warn: () => Effect.die(new Error('effect defect')),
    };
    const web = createTestMcpHandler({ material, logger: brokenLogger });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const okResponse = await web.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(okResponse.status).toBe(HTTP_OK);

      const forbiddenResponse = await web.handler(
        makeToolCallRequest({
          toolName: 'create_note',
          arguments: { title: 'Still enforced' },
          token,
        }),
      );
      expect(forbiddenResponse.status).toBe(HTTP_FORBIDDEN);
    } finally {
      await web.dispose();
    }

    const silentWeb = createTestMcpHandler({ material, logger: noopMcpAuthLogger });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const okResponse = await silentWeb.handler(
        makeToolCallRequest({ toolName: 'whoami', token }),
      );
      expect(okResponse.status).toBe(HTTP_OK);
    } finally {
      await silentWeb.dispose();
    }
  });

  it('preserves this binding for class loggers and isolates throwing getters and async rejections', async () => {
    const classLogger = new ClassBasedLogger();
    const classWeb = createTestMcpHandler({ material, logger: classLogger });
    try {
      const token = await mintToken(material, { scope: 'notes:read' });
      const okResponse = await classWeb.handler(makeToolCallRequest({ toolName: 'whoami', token }));
      expect(okResponse.status).toBe(HTTP_OK);
      expect(classLogger.entries.map((entry) => entry.message)).toContain('mcp.auth.authenticated');
    } finally {
      await classWeb.dispose();
    }

    const throwingGetterLogger: McpAuthLogger = {
      get debug(): McpAuthLogMethod {
        throw new Error('getter unavailable');
      },
    };
    const getterWeb = createTestMcpHandler({ material, logger: throwingGetterLogger });
    try {
      const missingResponse = await getterWeb.handler(makeToolCallRequest({ toolName: 'whoami' }));
      expect(missingResponse.status).toBe(HTTP_UNAUTHORIZED);
    } finally {
      await getterWeb.dispose();
    }

    const unhandled: Array<unknown> = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);
    const asyncWeb = createTestMcpHandler({
      material,
      logger: {
        debug: async () => {
          throw new Error('async sink failed');
        },
      },
    });
    try {
      const missingResponse = await asyncWeb.handler(makeToolCallRequest({ toolName: 'whoami' }));
      expect(missingResponse.status).toBe(HTTP_UNAUTHORIZED);
      await new Promise<void>((resolve) => {
        setImmediate(resolve);
      });
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      await asyncWeb.dispose();
    }
  });

  it('strips query strings from logged resource URIs and resource operation targets', async () => {
    const { entries, logger } = createMemoryLogger();
    const resourceWithQuery = `${TEST_RESOURCE}?tenant_secret=CANARY_RESOURCE_QUERY`;
    const targetUri = 'notes://book/chapters?token=CANARY_TARGET_QUERY';
    const verifier = makeJwtTokenVerifier({
      issuer: TEST_ISSUER,
      audience: resourceWithQuery,
      localJwks: material.jwks,
      logger,
    });
    const authMiddleware = makeMcpAuthMiddleware({
      resource: resourceWithQuery,
      authorizationServer: TEST_ISSUER,
      scopesSupported: ['notes:read'],
      toolScopes: { [targetUri]: ['notes:read'] },
      verifier,
      logger,
    });
    const web = HttpRouter.toWebHandler(
      HttpRouter.add('POST', '/mcp', HttpServerResponse.text('ok')).pipe(
        Layer.provide(authMiddleware.layer),
        Layer.provide(HttpServer.layerServices),
      ),
      { disableLogger: true },
    );
    try {
      const token = await mintToken(material, {
        audience: resourceWithQuery,
        scope: 'notes:read',
      });
      const response = await web.handler(
        new Request(TEST_RESOURCE, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'resources/read',
            params: { uri: targetUri },
          }),
        }),
      );
      expect(response.status).toBe(HTTP_OK);
      const serialized = JSON.stringify(entries);
      expect(serialized).not.toContain('CANARY_RESOURCE_QUERY');
      expect(serialized).not.toContain('CANARY_TARGET_QUERY');
      expect(entries[0]?.fields?.['resource']).toBe(TEST_RESOURCE);
      expect(entries[0]?.fields?.['targets']).toEqual(['notes://book/chapters']);
    } finally {
      await web.dispose();
    }
  });
});
