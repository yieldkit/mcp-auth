import { Schema } from 'effect';
import { McpProtocol } from 'effect/ai';
import { beforeAll, describe, expect, it } from 'vite-plus/test';

import type { McpAuthLogFields } from './logger.ts';
import type { TestSigningMaterial } from './mcp-auth.fixture.ts';

import {
  createSigningMaterial,
  createTestMcpHandler,
  makeToolCallRequest,
  mintToken,
  TEST_RESOURCE,
} from './mcp-auth.fixture.ts';

const HTTP_OK = 200;
const HTTP_BAD_REQUEST = 400;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;

/**
 * JSON-RPC batch response: one result per call.
 */
const BatchResults = Schema.Array(
  Schema.Struct({ id: Schema.Finite, result: Schema.Struct({ isError: Schema.Boolean }) }),
);

let material: TestSigningMaterial;

beforeAll(async () => {
  material = await createSigningMaterial();
});

describe('request handling', () => {
  it('rejects a malformed Authorization header without reading the request body', async () => {
    const web = createTestMcpHandler({ material });
    try {
      const request = makeToolCallRequest({ toolName: 'whoami' });
      request.headers.set('authorization', 'Basic dXNlcjpwYXNz');
      const response = await web.handler(request);
      expect(response.status).toBe(HTTP_UNAUTHORIZED);
      expect(request.bodyUsed).toBe(false);
    } finally {
      await web.dispose();
    }
  });

  it('strips query strings from the tool name logged for unknown tools', async () => {
    const entries: Array<readonly [string, McpAuthLogFields | undefined]> = [];
    const record = (message: string, fields?: McpAuthLogFields) => {
      entries.push([message, fields]);
    };
    const web = createTestMcpHandler({ material, logger: { debug: record, warn: record } });
    try {
      const token = await mintToken(material);
      const response = await web.handler(
        makeToolCallRequest({ toolName: 'missing_tool?secret=CANARY_TOOL_QUERY', token }),
      );
      expect(response.status).toBe(HTTP_BAD_REQUEST);
      const unknownTool = entries.find(([message]) => message === 'mcp.auth.unknown_tool');
      expect(unknownTool?.[1]?.['tool']).toBe('missing_tool');
      expect(JSON.stringify(entries)).not.toContain('CANARY_TOOL_QUERY');
    } finally {
      await web.dispose();
    }
  });

  it('authorizes every call of a JSON-RPC batch on the batch-capable 2025-03-26 revision', async () => {
    const web = createTestMcpHandler({ material, acceptBatches: true });
    const version = McpProtocol.v2025_03_26.protocolVersion;
    const send = (token: string, sessionId: string | undefined, body: unknown) => {
      const headers = new Headers({
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-protocol-version': version,
        authorization: `Bearer ${token}`,
      });
      if (sessionId !== undefined) {
        headers.set('mcp-session-id', sessionId);
      }

      return web.handler(
        new Request(TEST_RESOURCE, { method: 'POST', headers, body: JSON.stringify(body) }),
      );
    };
    const batch = [
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'whoami', arguments: {} } },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'create_note', arguments: { title: 'Batch' } },
      },
    ];
    try {
      const reader = await mintToken(material, { scope: 'notes:read' });
      const writer = await mintToken(material, { scope: 'notes:read notes:write' });
      const init = await send(writer, undefined, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: version,
          capabilities: {},
          clientInfo: { name: 'batch-client', version: '1.0.0' },
        },
      });
      expect(init.status).toBe(HTTP_OK);
      const sessionId = init.headers.get('mcp-session-id') ?? undefined;
      const forbidden = await send(reader, sessionId, batch);
      expect(forbidden.status).toBe(HTTP_FORBIDDEN);

      const allowed = await send(writer, sessionId, batch);
      expect(allowed.status).toBe(HTTP_OK);
      const results = Schema.decodeUnknownSync(BatchResults)(await allowed.json());
      expect(results.map((result) => [result.id, result.result.isError])).toEqual([
        [2, false],
        [3, false],
      ]);
    } finally {
      await web.dispose();
    }
  });
});
