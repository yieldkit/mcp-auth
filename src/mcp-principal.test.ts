import { describe, expect, it } from 'vite-plus/test';

import { TEST_CLIENT_ID, TEST_ISSUER, TEST_RESOURCE, TEST_SUBJECT } from './mcp-auth.fixture.ts';
import { hasAllScopes, hasScope, missingScopes } from './mcp-principal.ts';

describe('McpPrincipal scope helpers', () => {
  const samplePrincipal = {
    subject: TEST_SUBJECT,
    clientId: TEST_CLIENT_ID,
    audience: TEST_RESOURCE,
    scopes: ['notes:read', 'openid'],
    jti: 'jti_1',
    issuer: TEST_ISSUER,
    expiresAt: 2_000_000_000,
    rawToken: 'tok',
    claims: { sub: TEST_SUBJECT },
  };

  it('checks single and multiple scopes and lists missing scopes in order', () => {
    expect(hasScope(samplePrincipal, 'notes:read')).toBe(true);
    expect(hasScope(samplePrincipal, 'notes:write')).toBe(false);
    expect(hasAllScopes(samplePrincipal, ['notes:read', 'openid'])).toBe(true);
    expect(hasAllScopes(samplePrincipal, [])).toBe(true);
    expect(hasAllScopes(samplePrincipal, ['notes:read', 'notes:write'])).toBe(false);
    expect(
      missingScopes(samplePrincipal, ['notes:read', 'notes:write', 'admin', 'notes:write']),
    ).toEqual(['notes:write', 'admin']);
  });
});
