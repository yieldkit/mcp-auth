import { describe, expect, it } from 'vite-plus/test';

import {
  buildToolScopeMap,
  extractJsonRpcTargets,
  resolveOperationTargets,
  resolveRequiredScopes,
} from './scope-policy.ts';

describe('scope policy helpers', () => {
  it('extracts targets for tools, prompts, and resources across single and batch payloads', () => {
    expect(
      extractJsonRpcTargets([
        { jsonrpc: '2.0', id: 1, method: 'prompts/get', params: { name: 'secret_prompt' } },
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'resources/read',
          params: { uri: 'notes://private/1' },
        },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'resources/subscribe',
          params: { uri: 'notes://private/2' },
        },
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'resources/unsubscribe',
          params: { uri: 'notes://private/3' },
        },
      ]),
    ).toEqual(['secret_prompt', 'notes://private/1', 'notes://private/2', 'notes://private/3']);
  });

  it('rejects Mcp-Name headers that disagree with JSON-RPC body targets', () => {
    const mismatch = resolveOperationTargets('whoami', ['create_note']);
    expect(mismatch.ok).toBe(false);

    const match = resolveOperationTargets('create_note', ['create_note']);
    expect(match).toEqual({ ok: true, targets: ['create_note'] });
  });

  it('uses a prototype-safe Map so Object.prototype keys never match toolScopes', () => {
    const map = buildToolScopeMap({ create_note: ['notes:write'] });
    expect(
      resolveRequiredScopes(['notes:read'], map, ['toString', 'constructor', 'valueOf']),
    ).toEqual(['notes:read']);
    expect(resolveRequiredScopes(['notes:read'], map, ['create_note'])).toEqual([
      'notes:read',
      'notes:write',
    ]);
  });
});
