import { Tool, Toolkit } from 'effect/ai';
import { describe, expect, it } from 'vite-plus/test';

import type { AuthPolicy } from './auth-policy.ts';

import {
  buildAuthPolicy,
  extractJsonRpcOperations,
  resolveOperationTargets,
  resolveRequestRequirements,
} from './auth-policy.ts';
import * as McpAuth from './mcp-auth.ts';

const MFA = 'urn:example:acr:mfa';
const FIVE_MINUTES = 300;

const PublicTool = Tool.make('status').annotate(McpAuth.Public, true);
const PlainTool = Tool.make('whoami');
const WriteTool = Tool.make('create_note').annotate(McpAuth.Scopes, ['notes:write']);
const StepUpTool = Tool.make('delete_all')
  .annotate(McpAuth.Scopes, ['notes:write'])
  .annotate(McpAuth.StepUp, { acrValues: [MFA], maxAge: FIVE_MINUTES });

const toolCall = (name: string) => ({
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name },
});

describe('buildAuthPolicy', () => {
  it('reads tool rules from annotations and derives scopes_supported', () => {
    const policy = buildAuthPolicy({
      requiredScopes: ['notes:read'],
      toolkits: [Toolkit.make(PublicTool, PlainTool, WriteTool, StepUpTool)],
    });
    expect(policy.allowsAnonymous).toBe(true);
    expect(policy.scopesSupported).toEqual(['notes:read', 'notes:write']);
    expect(
      buildAuthPolicy({
        requiredScopes: ['notes:read'],
        additionalScopesSupported: ['offline_access', 'notes:read'],
      }).scopesSupported,
    ).toEqual(['notes:read', 'offline_access']);
    expect(policy.tools.get('status')).toEqual({ kind: 'public' });
    expect(policy.tools.get('whoami')).toEqual({
      kind: 'protected',
      scopes: [],
      stepUp: undefined,
      dpop: false,
    });
    expect(policy.tools.get('delete_all')).toEqual({
      kind: 'protected',
      scopes: ['notes:write'],
      stepUp: { acrValues: [MFA], maxAge: FIVE_MINUTES },
      dpop: false,
    });
  });

  it('applies McpAuth.toolkit rules to every tool, on top of their own scopes', () => {
    const policy = buildAuthPolicy({
      toolkits: [
        McpAuth.toolkit(Toolkit.make(PlainTool, WriteTool), {
          scopes: ['notes:admin'],
          stepUp: { acrValues: [MFA] },
        }),
      ],
    });
    expect(policy.tools.get('whoami')).toEqual({
      kind: 'protected',
      scopes: ['notes:admin'],
      stepUp: { acrValues: [MFA] },
      dpop: false,
    });
    expect(policy.tools.get('create_note')).toEqual({
      kind: 'protected',
      scopes: ['notes:admin', 'notes:write'],
      stepUp: { acrValues: [MFA] },
      dpop: false,
    });
  });

  it('throws at startup for contradictory or malformed annotations', () => {
    const cases: ReadonlyArray<readonly [string, () => AuthPolicy]> = [
      [
        'cannot also require',
        () =>
          buildAuthPolicy({
            toolkits: [
              Toolkit.make(
                Tool.make('a').annotate(McpAuth.Public, true).annotate(McpAuth.Scopes, ['x']),
              ),
            ],
          }),
      ],
      [
        'belongs to a toolkit protected',
        () =>
          buildAuthPolicy({
            toolkits: [McpAuth.toolkit(Toolkit.make(PublicTool), { scopes: ['notes:admin'] })],
          }),
      ],
      [
        'already sets stepUp',
        () =>
          buildAuthPolicy({
            toolkits: [McpAuth.toolkit(Toolkit.make(StepUpTool), { stepUp: { maxAge: 60 } })],
          }),
      ],
      [
        'more than one toolkit',
        () => buildAuthPolicy({ toolkits: [Toolkit.make(PlainTool), Toolkit.make(PlainTool)] }),
      ],
      [
        'invalid scope token',
        () =>
          buildAuthPolicy({
            toolkits: [Toolkit.make(Tool.make('a').annotate(McpAuth.Scopes, ['notes write']))],
          }),
      ],
      [
        'must set acrValues, maxAge, or both',
        () =>
          buildAuthPolicy({
            toolkits: [
              Toolkit.make(
                // @ts-expect-error -- a step-up requirement needs acrValues or maxAge.
                Tool.make('a').annotate(McpAuth.StepUp, {}),
              ),
            ],
          }),
      ],
      [
        'non-negative integer',
        () =>
          buildAuthPolicy({
            toolkits: [Toolkit.make(Tool.make('a').annotate(McpAuth.StepUp, { maxAge: -1 }))],
          }),
      ],
      [
        'empty acrValues',
        () =>
          buildAuthPolicy({
            toolkits: [Toolkit.make(Tool.make('a').annotate(McpAuth.StepUp, { acrValues: [] }))],
          }),
      ],
    ];
    for (const [message, build] of cases) {
      expect(build).toThrow(message);
    }
  });

  it('rejects inputs only JavaScript callers or untyped configs can produce', () => {
    const legacyToolScopes = { requiredScopes: [], toolScopes: { create_note: ['notes:write'] } };
    const legacyScopesSupported = { requiredScopes: [], scopesSupported: ['notes:read'] };
    const cases: ReadonlyArray<readonly [string, () => AuthPolicy]> = [
      [
        'must annotate McpAuth.Public with true',
        () =>
          buildAuthPolicy({
            // Tool.annotate does not narrow the value to `true`, so this compiles.
            toolkits: [Toolkit.make(Tool.make('a').annotate(McpAuth.Public, false))],
          }),
      ],
      ['toolScopes was removed', () => buildAuthPolicy(legacyToolScopes)],
      ['scopesSupported was removed', () => buildAuthPolicy(legacyScopesSupported)],
      // @ts-expect-error -- requiredScopes is an array, not a space-separated string.
      ['must be an array of strings', () => buildAuthPolicy({ requiredScopes: 'notes:read' })],
      // @ts-expect-error -- scopes are strings.
      ['must be an array of strings', () => buildAuthPolicy({ requiredScopes: [42] })],
      [
        'McpAuth.toolkit scopes contains an invalid scope token',
        () => buildAuthPolicy({ toolkits: [McpAuth.toolkit(Toolkit.make(), { scopes: ['a b'] })] }),
      ],
      [
        'McpAuth.toolkit stepUp has an empty acrValues list',
        () =>
          buildAuthPolicy({
            toolkits: [McpAuth.toolkit(Toolkit.make(), { stepUp: { acrValues: [] } })],
          }),
      ],
    ];
    for (const [message, build] of cases) {
      expect(build).toThrow(message);
    }
  });

  it('copies step-up rules so later changes to the caller object have no effect', () => {
    const stepUp = { acrValues: [MFA], maxAge: FIVE_MINUTES };
    const policy = buildAuthPolicy({
      toolkits: [Toolkit.make(Tool.make('a').annotate(McpAuth.StepUp, stepUp))],
    });
    stepUp.acrValues.push('urn:example:acr:password');
    stepUp.maxAge = 1_000_000;
    expect(policy.tools.get('a')).toEqual({
      kind: 'protected',
      scopes: [],
      stepUp: { acrValues: [MFA], maxAge: FIVE_MINUTES },
      dpop: false,
    });
  });
});

describe('resolveRequestRequirements', () => {
  const policy = buildAuthPolicy({
    requiredScopes: ['notes:read'],
    toolkits: [Toolkit.make(PublicTool, PlainTool, WriteTool, StepUpTool)],
  });
  const resolve = (body: unknown) =>
    resolveRequestRequirements(policy, extractJsonRpcOperations(body));

  it('allows anonymous access only for setup, listing, and public tool calls', () => {
    expect(resolve(toolCall('status'))).toMatchObject({ anonymousAllowed: true });
    expect(resolve({ jsonrpc: '2.0', id: 1, method: 'initialize' })).toMatchObject({
      anonymousAllowed: true,
    });
    expect(resolve({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).toMatchObject({
      anonymousAllowed: true,
    });
    expect(
      resolve({ jsonrpc: '2.0', id: 1, method: 'resources/read', params: { uri: 'notes://1' } }),
    ).toMatchObject({ anonymousAllowed: false, scopes: ['notes:read'] });
    expect(resolve([toolCall('status'), toolCall('whoami')])).toMatchObject({
      anonymousAllowed: false,
    });
    expect(resolve({ jsonrpc: '2.0', id: 1, result: {} })).toMatchObject({
      anonymousAllowed: false,
    });
    expect(resolve([])).toMatchObject({ anonymousAllowed: false });
  });

  it('never allows anonymous access when no tool is public', () => {
    const closed = buildAuthPolicy({ toolkits: [Toolkit.make(PlainTool)] });
    expect(
      resolveRequestRequirements(
        closed,
        extractJsonRpcOperations({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      ),
    ).toMatchObject({ anonymousAllowed: false });
  });

  it('collects base scopes, tool scopes, and step-up requirements', () => {
    expect(resolve(toolCall('delete_all'))).toEqual({
      kind: 'requirements',
      anonymousAllowed: false,
      scopes: ['notes:read', 'notes:write'],
      stepUps: [{ acrValues: [MFA], maxAge: FIVE_MINUTES }],
      dpop: false,
    });
  });

  it('fails closed for tools without a rule, nameless calls, and Object.prototype keys', () => {
    for (const name of ['purge_notes', 'toString', 'constructor', 'valueOf']) {
      expect(resolve(toolCall(name))).toEqual({ kind: 'unknown_tool', tool: name });
    }

    for (const params of [{}, null, [], 'whoami']) {
      expect(resolve({ jsonrpc: '2.0', id: 1, method: 'tools/call', params })).toEqual({
        kind: 'unknown_tool',
        tool: undefined,
      });
    }
  });
});

describe('resolveOperationTargets', () => {
  it('rejects Mcp-Name headers that disagree with JSON-RPC body targets', () => {
    expect(resolveOperationTargets('whoami', ['create_note']).ok).toBe(false);
    expect(resolveOperationTargets('create_note', ['create_note'])).toEqual({
      ok: true,
      targets: ['create_note'],
    });
  });

  it('extracts targets for tools, prompts, and resources across batch payloads', () => {
    expect(
      extractJsonRpcOperations([
        { jsonrpc: '2.0', id: 1, method: 'prompts/get', params: { name: 'secret_prompt' } },
        { jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'notes://1' } },
        { jsonrpc: '2.0', id: 3, method: 'resources/subscribe', params: { uri: 'notes://2' } },
      ]).map((operation) => operation.target),
    ).toEqual(['secret_prompt', 'notes://1', 'notes://2']);
  });
});
