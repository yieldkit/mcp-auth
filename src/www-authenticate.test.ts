import { HttpServerResponse } from 'effect/http';
import { describe, expect, it } from 'vite-plus/test';

import { TEST_METADATA_URL } from './mcp-auth.fixture.ts';
import {
  formatBearerChallenge,
  insufficientUserAuthenticationResponse,
} from './www-authenticate.ts';

const PRINTABLE_ASCII_PATTERN = /^[\u0020-\u007e]+$/;

describe('WWW-Authenticate challenge formatting', () => {
  it('escapes quoted-string values and orders parameters cleanly', () => {
    const challenge = formatBearerChallenge({
      resourceMetadataUrl: TEST_METADATA_URL,
      error: 'invalid_token',
      errorDescription: 'bad "token" \\ value\nnext',
      scope: ['notes:read', 'notes:write'],
    });
    const expectedChallenge = [
      'Bearer error="invalid_token"',
      String.raw`error_description="bad \"token\" \\ value next"`,
      'scope="notes:read notes:write"',
      `resource_metadata="${TEST_METADATA_URL}"`,
    ].join(', ');
    expect(challenge).toBe(expectedChallenge);
  });

  it('sanitizes control and non-ASCII characters to printable US-ASCII', () => {
    const challenge = formatBearerChallenge({
      resourceMetadataUrl: TEST_METADATA_URL,
      error: 'invalid_token',
      errorDescription: 'Token café — invalid\r\n\t\u007f🔑',
    });
    expect(PRINTABLE_ASCII_PATTERN.test(challenge)).toBe(true);
    expect(challenge).toContain('error_description="Token caf? ? invalid    ?"');
  });

  it('rejects a max_age that is not a non-negative integer', () => {
    expect(formatBearerChallenge({ resourceMetadataUrl: TEST_METADATA_URL, maxAge: 0 })).toContain(
      'max_age="0"',
    );
    for (const maxAge of [-1, 0.5, Number.POSITIVE_INFINITY, Number.NaN]) {
      expect(() =>
        insufficientUserAuthenticationResponse({ resourceMetadataUrl: TEST_METADATA_URL, maxAge }),
      ).toThrow('max_age must be a non-negative integer');
    }
  });

  it('leaves acr_values out of both header and body when the list is empty', async () => {
    const response = insufficientUserAuthenticationResponse({
      resourceMetadataUrl: TEST_METADATA_URL,
      acrValues: [''],
      maxAge: 300,
    });
    expect(response.headers['www-authenticate']).not.toContain('acr_values');
    expect(await HttpServerResponse.toWeb(response).json()).not.toHaveProperty('acr_values');
  });
});
