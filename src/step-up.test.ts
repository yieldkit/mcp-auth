import { describe, expect, it } from 'vite-plus/test';

import type { McpPrincipalData } from './mcp-principal.ts';

import { mergeStepUps, satisfiesStepUp } from './step-up.ts';

const NOW = 1_000_000;
const MAX_AGE = 300;
const MFA = 'urn:example:acr:mfa';
const HWK = 'urn:example:acr:hwk';

/**
 * Builds a principal whose token carries `claims`.
 */
const principal = (claims: McpPrincipalData['claims']): McpPrincipalData => ({
  subject: 'usr_1',
  clientId: 'client_1',
  audience: 'https://mcp.example.test/mcp',
  scopes: [],
  jti: null,
  issuer: 'https://idp.example.test',
  expiresAt: NOW + MAX_AGE,
  rawToken: 'test-token',
  claims,
});

describe('satisfiesStepUp', () => {
  it('accepts an auth_time within maxAge and small clock skew, nothing else', () => {
    const stepUp = { maxAge: MAX_AGE };
    const cases: ReadonlyArray<readonly [number, boolean]> = [
      [NOW - MAX_AGE, true],
      [NOW - MAX_AGE - 1, false],
      [NOW + 30, true],
      [NOW + 3600, false],
      [NOW * 1000, false],
    ];
    expect(
      cases.map(([authTime]) => satisfiesStepUp(principal({ auth_time: authTime }), stepUp, NOW)),
    ).toEqual(cases.map(([, expected]) => expected));
  });
});

describe('mergeStepUps', () => {
  it('asks for an acr every call accepts and the smallest maxAge', () => {
    expect(
      mergeStepUps([
        { acrValues: [MFA, HWK] },
        { acrValues: [HWK], maxAge: MAX_AGE },
        { maxAge: 60 },
      ]),
    ).toEqual({ acrValues: [HWK], maxAge: 60 });
    expect(mergeStepUps([{ acrValues: [MFA] }, { acrValues: [HWK] }])).toEqual({
      acrValues: [MFA],
      maxAge: undefined,
    });
  });
});
